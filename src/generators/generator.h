/*
 * generator.h — eBPF program generator interface
 *
 * Each generator template implements this interface to produce
 * structured eBPF programs targeting specific verifier code paths.
 */

#ifndef GENERATOR_H
#define GENERATOR_H

#include "src/common/ebpf_inst.h"
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

/* ── Generation config ───────────────────────────────────────────── */

struct gen_config {
    uint64_t seed;           /* RNG seed (0 = random) */
    int      max_insns;      /* max instructions to generate (default 64) */
    int      oracle_map_fd;  /* fd of the oracle map for value snapshots */
    int      fuzz_map_fd;    /* fd of ARRAY map for PTR_TO_MAP_VALUE fuzzing (-1 = disabled) */
    int      complexity;     /* 1=simple, 2=medium, 3=complex */
};

static inline void gen_config_default(struct gen_config *cfg)
{
    cfg->seed = 0;
    cfg->max_insns = 64;
    cfg->oracle_map_fd = -1;
    cfg->fuzz_map_fd = -1;
    cfg->complexity = 2;
}

/* ── Generation result ───────────────────────────────────────────── */

struct gen_result {
    struct bpf_prog_builder prog;
    int      num_oracle_points;   /* how many register snapshots were inserted */
    int      oracle_insn_idxs[64]; /* insn indices where snapshots were taken */
    int      oracle_reg_nums[64];  /* which register was snapshotted at each point */
    int      oracle_map_keys[64];  /* map key used for each snapshot */
};

static inline void gen_result_init(struct gen_result *gr)
{
    prog_builder_init(&gr->prog);
    gr->num_oracle_points = 0;
}

/* ── Simple PRNG (xoshiro128+) ───────────────────────────────────── */

struct rng_state {
    uint64_t s[2];
};

static inline void rng_init(struct rng_state *rng, uint64_t seed)
{
    if (seed == 0)
        seed = (uint64_t)time(NULL) ^ (uint64_t)getpid();
    /* SplitMix64 to initialize state */
    seed += 0x9e3779b97f4a7c15ULL;
    seed = (seed ^ (seed >> 30)) * 0xbf58476d1ce4e5b9ULL;
    seed = (seed ^ (seed >> 27)) * 0x94d049bb133111ebULL;
    rng->s[0] = seed ^ (seed >> 31);
    seed += 0x9e3779b97f4a7c15ULL;
    seed = (seed ^ (seed >> 30)) * 0xbf58476d1ce4e5b9ULL;
    seed = (seed ^ (seed >> 27)) * 0x94d049bb133111ebULL;
    rng->s[1] = seed ^ (seed >> 31);
}

static inline uint64_t rotl(uint64_t x, int k)
{
    return (x << k) | (x >> (64 - k));
}

static inline uint64_t rng_next(struct rng_state *rng)
{
    uint64_t s0 = rng->s[0], s1 = rng->s[1];
    uint64_t result = s0 + s1;
    s1 ^= s0;
    rng->s[0] = rotl(s0, 24) ^ s1 ^ (s1 << 16);
    rng->s[1] = rotl(s1, 37);
    return result;
}

/* Random integer in [0, max) */
static inline uint32_t rng_range(struct rng_state *rng, uint32_t max)
{
    if (max <= 1) return 0;
    return (uint32_t)(rng_next(rng) % max);
}

/* Random choice from interesting_imm32 table */
static inline int32_t rng_interesting_imm(struct rng_state *rng)
{
    return interesting_imm32[rng_range(rng, NUM_INTERESTING_IMM32)];
}

/* Random register (R0-R9, avoiding R10/FP) */
static inline int rng_gpr(struct rng_state *rng)
{
    return (int)rng_range(rng, 10);
}

/* Random callee-saved register (R6-R9) */
static inline int rng_callee_saved(struct rng_state *rng)
{
    return 6 + (int)rng_range(rng, 4);
}

/* ── Oracle instrumentation helpers ──────────────────────────────── */

/*
 * Emit instructions to snapshot register `reg` into oracle map at `key`.
 * This generates:
 *   // Save r1-r5 (caller-saved) on stack if needed
 *   *(u64 *)(fp - 8)  = reg_val     // store value to snapshot
 *   *(u32 *)(fp - 16) = key         // store map key
 *   r1 = map_fd                     // LD_MAP_FD
 *   r2 = fp - 16                    // key pointer
 *   r3 = fp - 8                     // value pointer
 *   r4 = 0 (BPF_ANY)
 *   call bpf_map_update_elem
 *
 * Returns number of instructions emitted (or -1 on error).
 * Clobbers: r1-r5 (as per BPF calling convention).
 */
static inline int emit_oracle_snapshot(struct bpf_prog_builder *pb,
                                       int reg, int map_fd, int key)
{
    int start = pb->len;

    /* Store the value we want to snapshot at fp-8 */
    prog_builder_emit(pb, BPF_STX_MEM(BPF_DW, BPF_REG_FP, reg, -8));

    /* Store the map key at fp-16 */
    prog_builder_emit(pb, BPF_ST_MEM(BPF_W, BPF_REG_FP, -16, key));

    /* r1 = map_fd */
    prog_builder_emit_map_fd(pb, BPF_REG_1, map_fd);

    /* r2 = fp - 16 (key pointer) */
    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_2, BPF_REG_FP));
    prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -16));

    /* r3 = fp - 8 (value pointer) */
    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_3, BPF_REG_FP));
    prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, -8));

    /* r4 = 0 (BPF_ANY) */
    prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_4, 0));

    /* call bpf_map_update_elem */
    prog_builder_emit(pb, BPF_EMIT_CALL(BPF_FUNC_map_update_elem));

    return pb->len - start;
}

/* ── Generator function type ─────────────────────────────────────── */

typedef int (*generator_fn)(const struct gen_config *cfg,
                            struct gen_result *result,
                            struct rng_state *rng);

/* ── Generator registry ──────────────────────────────────────────── */

struct generator_entry {
    const char   *name;
    const char   *description;
    generator_fn  generate;
};

/* Generators implemented in separate files */
int gen_alu32_bitwise(const struct gen_config *cfg,
                      struct gen_result *result,
                      struct rng_state *rng);

int gen_32_64_boundary(const struct gen_config *cfg,
                       struct gen_result *result,
                       struct rng_state *rng);

int gen_micro(const struct gen_config *cfg,
              struct gen_result *result,
              struct rng_state *rng);

int gen_random_body(const struct gen_config *cfg,
                    struct gen_result *result,
                    struct rng_state *rng);

#endif /* GENERATOR_H */
