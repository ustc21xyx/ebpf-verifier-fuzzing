/*
 * ebpf_inst.h — eBPF instruction definitions and construction macros
 *
 * Covers the full BPF ISA (RFC 9669) with emphasis on ALU32 variants
 * which are high-priority fuzzing targets for verifier bounds tracking bugs.
 */

#ifndef EBPF_INST_H
#define EBPF_INST_H

#include <stdint.h>
#include <linux/bpf.h>

/* ── Instruction classes ─────────────────────────────────────────── */

#define BPF_CLASS(code)  ((code) & 0x07)
#define BPF_LD           0x00
#define BPF_LDX          0x01
#define BPF_ST           0x02
#define BPF_STX          0x03
/* 0x04 = BPF_ALU (32-bit) */
/* 0x05 = BPF_JMP (64-bit) */
/* 0x06 = BPF_JMP32 */
/* 0x07 = BPF_ALU64 */

#ifndef BPF_ALU
#define BPF_ALU          0x04
#endif
#ifndef BPF_JMP
#define BPF_JMP          0x05
#endif
#ifndef BPF_JMP32
#define BPF_JMP32        0x06
#endif
#ifndef BPF_ALU64
#define BPF_ALU64        0x07
#endif

/* ── ALU operation codes ─────────────────────────────────────────── */

#ifndef BPF_ADD
#define BPF_ADD          0x00
#endif
#ifndef BPF_SUB
#define BPF_SUB          0x10
#endif
#ifndef BPF_MUL
#define BPF_MUL          0x20
#endif
#ifndef BPF_DIV
#define BPF_DIV          0x30
#endif
#ifndef BPF_OR
#define BPF_OR           0x40
#endif
#ifndef BPF_AND
#define BPF_AND          0x50
#endif
#ifndef BPF_LSH
#define BPF_LSH          0x60
#endif
#ifndef BPF_RSH
#define BPF_RSH          0x70
#endif
#ifndef BPF_NEG
#define BPF_NEG          0x80
#endif
#ifndef BPF_MOD
#define BPF_MOD          0x90
#endif
#ifndef BPF_XOR
#define BPF_XOR          0xa0
#endif
#ifndef BPF_MOV
#define BPF_MOV          0xb0
#endif
#ifndef BPF_ARSH
#define BPF_ARSH         0xc0
#endif

/* Endian byte swap */
#ifndef BPF_END
#define BPF_END          0xd0
#endif
#ifndef BPF_TO_LE
#define BPF_TO_LE        0x00
#endif
#ifndef BPF_TO_BE
#define BPF_TO_BE        0x08
#endif

/* ── Source operand ───────────────────────────────────────────────── */

#ifndef BPF_K
#define BPF_K            0x00
#endif
#ifndef BPF_X
#define BPF_X            0x08
#endif

/* ── Memory access sizes ─────────────────────────────────────────── */

#ifndef BPF_W
#define BPF_W            0x00  /* 32-bit */
#endif
#ifndef BPF_H
#define BPF_H            0x08  /* 16-bit */
#endif
#ifndef BPF_B
#define BPF_B            0x10  /* 8-bit  */
#endif
#ifndef BPF_DW
#define BPF_DW           0x18  /* 64-bit */
#endif

/* ── Memory access modes ─────────────────────────────────────────── */

#ifndef BPF_MEM
#define BPF_MEM          0x60
#endif
#ifndef BPF_ATOMIC
#define BPF_ATOMIC       0xc0
#endif

/* ── Jump condition codes ────────────────────────────────────────── */

#ifndef BPF_JA
#define BPF_JA           0x00
#endif
#ifndef BPF_JEQ
#define BPF_JEQ          0x10
#endif
#ifndef BPF_JGT
#define BPF_JGT          0x20
#endif
#ifndef BPF_JGE
#define BPF_JGE          0x30
#endif
#ifndef BPF_JSET
#define BPF_JSET         0x40
#endif
#ifndef BPF_JNE
#define BPF_JNE          0x50
#endif
#ifndef BPF_JSGT
#define BPF_JSGT         0x60
#endif
#ifndef BPF_JSGE
#define BPF_JSGE         0x70
#endif
#ifndef BPF_JLT
#define BPF_JLT          0xa0
#endif
#ifndef BPF_JLE
#define BPF_JLE          0xb0
#endif
#ifndef BPF_JSLT
#define BPF_JSLT         0xc0
#endif
#ifndef BPF_JSLE
#define BPF_JSLE         0xd0
#endif
#ifndef BPF_CALL
#define BPF_CALL         0x80
#endif
#ifndef BPF_EXIT
#define BPF_EXIT         0x90
#endif

/* ── Registers ───────────────────────────────────────────────────── */

#define BPF_REG_0        0
#define BPF_REG_1        1
#define BPF_REG_2        2
#define BPF_REG_3        3
#define BPF_REG_4        4
#define BPF_REG_5        5
#define BPF_REG_6        6   /* callee-saved */
#define BPF_REG_7        7   /* callee-saved */
#define BPF_REG_8        8   /* callee-saved */
#define BPF_REG_9        9   /* callee-saved */
#define BPF_REG_10       10  /* frame pointer, read-only */
#define BPF_REG_FP       BPF_REG_10
#ifndef MAX_BPF_REG
#define MAX_BPF_REG      11
#endif

/* ── Instruction structure ───────────────────────────────────────── */

/* Use kernel's struct bpf_insn if available, otherwise define our own */
#ifndef __LINUX_BPF_H__
struct bpf_insn {
    uint8_t  code;
    uint8_t  dst_reg:4;
    uint8_t  src_reg:4;
    int16_t  off;
    int32_t  imm;
};
#endif

/* ── Construction macros ─────────────────────────────────────────── */

/* Raw instruction */
#define BPF_RAW_INSN(CODE, DST, SRC, OFF, IMM)                 \
    ((struct bpf_insn) {                                        \
        .code    = (CODE),                                      \
        .dst_reg = (DST),                                       \
        .src_reg = (SRC),                                       \
        .off     = (OFF),                                       \
        .imm     = (IMM),                                       \
    })

/* ── ALU64 (64-bit operations) ───────────────────────────────────── */

/* ALU64 reg = reg OP reg */
#define BPF_ALU64_REG(OP, DST, SRC)                             \
    BPF_RAW_INSN(BPF_ALU64 | BPF_OP(OP) | BPF_X, DST, SRC, 0, 0)

/* ALU64 reg = reg OP imm */
#define BPF_ALU64_IMM(OP, DST, IMM)                             \
    BPF_RAW_INSN(BPF_ALU64 | BPF_OP(OP) | BPF_K, DST, 0, 0, IMM)

/* ── ALU32 (32-bit operations — critical for verifier bounds bugs) ─ */

/* ALU32 reg = reg OP reg */
#define BPF_ALU32_REG(OP, DST, SRC)                             \
    BPF_RAW_INSN(BPF_ALU | BPF_OP(OP) | BPF_X, DST, SRC, 0, 0)

/* ALU32 reg = reg OP imm */
#define BPF_ALU32_IMM(OP, DST, IMM)                             \
    BPF_RAW_INSN(BPF_ALU | BPF_OP(OP) | BPF_K, DST, 0, 0, IMM)

/* ── MOV ─────────────────────────────────────────────────────────── */

/* 64-bit mov: dst = src */
#define BPF_MOV64_REG(DST, SRC)                                 \
    BPF_RAW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, DST, SRC, 0, 0)

/* 64-bit mov: dst = imm (sign-extended) */
#define BPF_MOV64_IMM(DST, IMM)                                 \
    BPF_RAW_INSN(BPF_ALU64 | BPF_MOV | BPF_K, DST, 0, 0, IMM)

/* 32-bit mov: dst = src (zero-extends upper 32 bits) */
#define BPF_MOV32_REG(DST, SRC)                                 \
    BPF_RAW_INSN(BPF_ALU | BPF_MOV | BPF_X, DST, SRC, 0, 0)

/* 32-bit mov: dst = imm */
#define BPF_MOV32_IMM(DST, IMM)                                 \
    BPF_RAW_INSN(BPF_ALU | BPF_MOV | BPF_K, DST, 0, 0, IMM)

/* ── Endian byte swap ────────────────────────────────────────────── */

#define BPF_ENDIAN(TYPE, DST, LEN)                              \
    BPF_RAW_INSN(BPF_ALU | BPF_END | (TYPE), DST, 0, 0, LEN)

/* ── Memory load/store ───────────────────────────────────────────── */

/* LDX: dst = *(size *)(src + off) */
#define BPF_LDX_MEM(SIZE, DST, SRC, OFF)                        \
    BPF_RAW_INSN(BPF_LDX | (SIZE) | BPF_MEM, DST, SRC, OFF, 0)

/* STX: *(size *)(dst + off) = src */
#define BPF_STX_MEM(SIZE, DST, SRC, OFF)                        \
    BPF_RAW_INSN(BPF_STX | (SIZE) | BPF_MEM, DST, SRC, OFF, 0)

/* ST: *(size *)(dst + off) = imm */
#define BPF_ST_MEM(SIZE, DST, OFF, IMM)                         \
    BPF_RAW_INSN(BPF_ST | (SIZE) | BPF_MEM, DST, 0, OFF, IMM)

/* ── 64-bit immediate load (2 instructions) ──────────────────────── */

#define BPF_LD_IMM64(DST, IMM64)                                \
    BPF_RAW_INSN(BPF_LD | BPF_DW | BPF_IMM, DST, 0, 0,        \
                 (uint32_t)(IMM64)),                             \
    BPF_RAW_INSN(0, 0, 0, 0, (uint32_t)((uint64_t)(IMM64) >> 32))

/* Load map fd as 64-bit immediate (src_reg=BPF_PSEUDO_MAP_FD) */
#define BPF_LD_MAP_FD(DST, MAP_FD)                              \
    BPF_RAW_INSN(BPF_LD | BPF_DW | BPF_IMM, DST,               \
                 BPF_PSEUDO_MAP_FD, 0, (MAP_FD)),               \
    BPF_RAW_INSN(0, 0, 0, 0, 0)

#ifndef BPF_PSEUDO_MAP_FD
#define BPF_PSEUDO_MAP_FD  1
#endif

/* ── Jump instructions (64-bit comparison) ───────────────────────── */

/* JMP reg, reg: if (dst OP src) goto +off */
#define BPF_JMP_REG(OP, DST, SRC, OFF)                          \
    BPF_RAW_INSN(BPF_JMP | BPF_OP(OP) | BPF_X, DST, SRC, OFF, 0)

/* JMP reg, imm: if (dst OP imm) goto +off */
#define BPF_JMP_IMM(OP, DST, IMM, OFF)                          \
    BPF_RAW_INSN(BPF_JMP | BPF_OP(OP) | BPF_K, DST, 0, OFF, IMM)

/* Unconditional jump */
#define BPF_JMP_A(OFF)                                          \
    BPF_RAW_INSN(BPF_JMP | BPF_JA, 0, 0, OFF, 0)

/* ── Jump32 instructions (32-bit comparison) ─────────────────────── */

#define BPF_JMP32_REG(OP, DST, SRC, OFF)                        \
    BPF_RAW_INSN(BPF_JMP32 | BPF_OP(OP) | BPF_X, DST, SRC, OFF, 0)

#define BPF_JMP32_IMM(OP, DST, IMM, OFF)                        \
    BPF_RAW_INSN(BPF_JMP32 | BPF_OP(OP) | BPF_K, DST, 0, OFF, IMM)

/* ── Function call / exit ────────────────────────────────────────── */

#define BPF_EMIT_CALL(FUNC)                                     \
    BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, (FUNC))

/* BPF-to-BPF subfunction call (src_reg=1 = pseudo call, imm=pc-relative offset) */
#ifndef BPF_PSEUDO_CALL
#define BPF_PSEUDO_CALL  1
#endif

#define BPF_CALL_SUBFUNC(OFFSET)                                \
    BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, (OFFSET))

#define BPF_EXIT_INSN()                                         \
    BPF_RAW_INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

/* ── Atomic operations ───────────────────────────────────────────── */

#define BPF_ATOMIC_OP(SIZE, OP, DST, SRC, OFF)                  \
    BPF_RAW_INSN(BPF_STX | (SIZE) | BPF_ATOMIC, DST, SRC, OFF, (OP))

/* Common atomic ops */
#ifndef BPF_FETCH
#define BPF_FETCH        0x01
#endif
#ifndef BPF_XCHG
#define BPF_XCHG         (0xe0 | BPF_FETCH)
#endif
#ifndef BPF_CMPXCHG
#define BPF_CMPXCHG      (0xf0 | BPF_FETCH)
#endif

/* ── BPF_OP helper (extract operation from code) ─────────────────── */

#ifndef BPF_OP
#define BPF_OP(code)     ((code) & 0xf0)
#endif

/* ── Helper function IDs (subset used in fuzzing) ────────────────── */

#define BPF_FUNC_unspec                  0
#define BPF_FUNC_map_lookup_elem         1
#define BPF_FUNC_map_update_elem         2
#define BPF_FUNC_map_delete_elem         3
#define BPF_FUNC_probe_read              4
#define BPF_FUNC_ktime_get_ns            5
#define BPF_FUNC_trace_printk            6
#define BPF_FUNC_get_prandom_u32         7
#define BPF_FUNC_get_smp_processor_id    8
#define BPF_FUNC_tail_call               12
#define BPF_FUNC_get_current_pid_tgid    14
#define BPF_FUNC_get_current_uid_gid     15
#define BPF_FUNC_ringbuf_output          130
#define BPF_FUNC_ringbuf_reserve         131
#define BPF_FUNC_ringbuf_submit          132
#define BPF_FUNC_ringbuf_discard         133

/* ── Program builder helpers ─────────────────────────────────────── */

/* Maximum instructions in a generated program */
#define MAX_INSNS         4096

/* Program buffer — collects instructions before loading */
struct bpf_prog_builder {
    struct bpf_insn insns[MAX_INSNS];
    int             len;
};

static inline void prog_builder_init(struct bpf_prog_builder *pb)
{
    pb->len = 0;
}

static inline int prog_builder_emit(struct bpf_prog_builder *pb,
                                    struct bpf_insn insn)
{
    if (pb->len >= MAX_INSNS)
        return -1;
    pb->insns[pb->len++] = insn;
    return 0;
}

/* Emit a 2-instruction sequence (e.g., BPF_LD_IMM64) */
static inline int prog_builder_emit2(struct bpf_prog_builder *pb,
                                     struct bpf_insn insn1,
                                     struct bpf_insn insn2)
{
    if (pb->len + 2 > MAX_INSNS)
        return -1;
    pb->insns[pb->len++] = insn1;
    pb->insns[pb->len++] = insn2;
    return 0;
}

/* Emit LD_MAP_FD (2 insns) — convenience wrapper */
static inline int prog_builder_emit_map_fd(struct bpf_prog_builder *pb,
                                           int dst, int map_fd)
{
    struct bpf_insn insns[2] = { BPF_LD_MAP_FD(dst, map_fd) };
    return prog_builder_emit2(pb, insns[0], insns[1]);
}

/* ── Useful constants for fuzzing ────────────────────────────────── */

/* ALU operations that are high-value fuzzing targets */
static const int alu_bitwise_ops[] = { BPF_AND, BPF_OR, BPF_XOR };
#define NUM_BITWISE_OPS 3

/* All ALU operations */
static const int alu_all_ops[] = {
    BPF_ADD, BPF_SUB, BPF_MUL, BPF_DIV, BPF_OR, BPF_AND,
    BPF_LSH, BPF_RSH, BPF_MOD, BPF_XOR, BPF_MOV, BPF_ARSH
};
#define NUM_ALU_OPS 12

/* Jump condition codes */
static const int jmp_ops[] = {
    BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET, BPF_JNE,
    BPF_JSGT, BPF_JSGE, BPF_JLT, BPF_JLE, BPF_JSLT, BPF_JSLE
};
#define NUM_JMP_OPS 11

/* Interesting 32-bit boundary values for fuzzing */
static const int32_t interesting_imm32[] = {
    0, 1, -1, 2, -2,
    0x7f, 0x80, 0xff,
    0x7fff, 0x8000, 0xffff,
    0x7fffffff, (int32_t)0x80000000, (int32_t)0xffffffff,
    0x100, 0x10000, 0x1000000,
    31, 32, 63,  /* shift amounts at boundaries */
};
#define NUM_INTERESTING_IMM32 (sizeof(interesting_imm32) / sizeof(interesting_imm32[0]))

#endif /* EBPF_INST_H */
