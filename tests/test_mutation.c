/*
 * test_mutation.c — Unit tests for mutation operators, repair, and corpus
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "src/common/ebpf_inst.h"
#include "src/generators/generator.h"
#include "src/verifier/coverage.h"
#include "src/verifier/mutation.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) \
    do { printf("  TEST: %-50s ", name); } while(0)

#define PASS() \
    do { printf("PASS\n"); tests_passed++; } while(0)

#define FAIL(msg) \
    do { printf("FAIL: %s\n", msg); tests_failed++; } while(0)

#define CHECK(cond, msg) \
    do { if (!(cond)) { FAIL(msg); return; } } while(0)

/* ── Helper: build a minimal valid program ───────────────────────── */

static void build_test_program(struct mutation_buf *mb, int body_len)
{
    int idx = 0;

    /* Header: 3 MOV64_IMM (R6, R7, R8) + 1 STX_MEM */
    mb->insns[idx++] = BPF_MOV64_IMM(BPF_REG_6, 0x1234);
    mb->insns[idx++] = BPF_MOV64_IMM(BPF_REG_7, 0x5678);
    mb->insns[idx++] = BPF_MOV64_IMM(BPF_REG_8, 0x9abc);
    mb->insns[idx++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, BPF_REG_6, -24);
    mb->header_len = idx;

    /* Body: simple ALU operations */
    for (int i = 0; i < body_len; i++) {
        mb->insns[idx++] = BPF_ALU64_IMM(BPF_ADD, BPF_REG_6, i + 1);
    }
    mb->body_end = idx;

    /* Footer: mov r0 = r6; exit */
    mb->insns[idx++] = BPF_MOV64_REG(BPF_REG_0, BPF_REG_6);
    mb->insns[idx++] = BPF_EXIT_INSN();
    mb->len = idx;
}

/* ── Test: INSERT increases length by 1 ──────────────────────────── */

static void test_insert_length(void)
{
    TEST("INSERT increases length by 1");
    struct mutation_buf mb;
    build_test_program(&mb, 5);
    int orig_len = mb.len;
    int orig_body = body_len(&mb);

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_insert(&mb, &rng);

    CHECK(mb.len == orig_len + 1, "total length should increase by 1");
    CHECK(body_len(&mb) == orig_body + 1, "body length should increase by 1");
    PASS();
}

/* ── Test: DELETE decreases length by 1 ──────────────────────────── */

static void test_delete_length(void)
{
    TEST("DELETE decreases length by 1");
    struct mutation_buf mb;
    build_test_program(&mb, 5);
    int orig_len = mb.len;
    int orig_body = body_len(&mb);

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_delete(&mb, &rng);

    CHECK(mb.len == orig_len - 1, "total length should decrease by 1");
    CHECK(body_len(&mb) == orig_body - 1, "body length should decrease by 1");
    PASS();
}

/* ── Test: REPLACE preserves length ──────────────────────────────── */

static void test_replace_length(void)
{
    TEST("REPLACE preserves length");
    struct mutation_buf mb;
    build_test_program(&mb, 5);
    int orig_len = mb.len;

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_replace(&mb, &rng);

    CHECK(mb.len == orig_len, "length should be unchanged");
    PASS();
}

/* ── Test: DELETE preserves at least 1 body insn ─────────────────── */

static void test_delete_min_body(void)
{
    TEST("DELETE preserves minimum 1 body insn");
    struct mutation_buf mb;
    build_test_program(&mb, 1);  /* only 1 body insn */
    int orig_len = mb.len;

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_delete(&mb, &rng);

    CHECK(mb.len == orig_len, "should not delete when body_len=1");
    PASS();
}

/* ── Test: SWAP preserves length and changes something ───────────── */

static void test_swap_preserves_length(void)
{
    TEST("SWAP preserves length");
    struct mutation_buf mb;
    build_test_program(&mb, 10);
    int orig_len = mb.len;

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_swap(&mb, &rng);

    CHECK(mb.len == orig_len, "length should be unchanged after swap");
    PASS();
}

/* ── Test: IMM_FLIP changes imm field ────────────────────────────── */

static void test_imm_flip(void)
{
    TEST("IMM_FLIP changes imm field");
    struct mutation_buf mb;
    build_test_program(&mb, 5);

    /* Record original imm values in body */
    int32_t orig_imms[5];
    for (int i = 0; i < 5; i++)
        orig_imms[i] = mb.insns[mb.header_len + i].imm;

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_imm_flip(&mb, &rng);

    /* At least one imm should have changed */
    int changed = 0;
    for (int i = 0; i < 5; i++) {
        if (mb.insns[mb.header_len + i].imm != orig_imms[i])
            changed = 1;
    }
    CHECK(changed, "at least one imm should change");
    PASS();
}

/* ── Test: IMM_BOUNDARY sets boundary value ──────────────────────── */

static void test_imm_boundary(void)
{
    TEST("IMM_BOUNDARY sets interesting value");
    struct mutation_buf mb;
    build_test_program(&mb, 5);

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_imm_boundary(&mb, &rng);

    /* Check that the modified insn's imm is in interesting_imm32 */
    int found = 0;
    for (int i = 0; i < 5; i++) {
        int32_t imm = mb.insns[mb.header_len + i].imm;
        for (int j = 0; j < (int)NUM_INTERESTING_IMM32; j++) {
            if (imm == interesting_imm32[j]) {
                found = 1;
                break;
            }
        }
        if (found) break;
    }
    CHECK(found, "modified imm should be an interesting boundary value");
    PASS();
}

/* ── Test: repair fixes div-by-zero ──────────────────────────────── */

static void test_repair_div_by_zero(void)
{
    TEST("repair_program fixes DIV imm=0");
    struct mutation_buf mb;
    build_test_program(&mb, 3);

    /* Replace a body insn with DIV imm=0 */
    mb.insns[mb.header_len] = BPF_ALU64_IMM(BPF_DIV, BPF_REG_6, 0);

    repair_program(&mb);

    CHECK(mb.insns[mb.header_len].imm != 0, "DIV imm should not be 0 after repair");
    PASS();
}

/* ── Test: repair fixes MOD imm=0 ───────────────────────────────── */

static void test_repair_mod_by_zero(void)
{
    TEST("repair_program fixes MOD imm=0");
    struct mutation_buf mb;
    build_test_program(&mb, 3);

    /* MOD imm=0 */
    mb.insns[mb.header_len + 1] = BPF_ALU32_IMM(BPF_MOD, BPF_REG_7, 0);

    repair_program(&mb);

    CHECK(mb.insns[mb.header_len + 1].imm != 0, "MOD imm should not be 0 after repair");
    PASS();
}

/* ── Test: repair fixes uninitialized register read ──────────────── */

static void test_repair_uninit_reg(void)
{
    TEST("repair_program fixes uninitialized reg read");
    struct mutation_buf mb;
    build_test_program(&mb, 3);

    /* ALU64 R6 += R9 (R9 is NOT initialized in our test header) */
    mb.insns[mb.header_len] = BPF_ALU64_REG(BPF_ADD, BPF_REG_6, BPF_REG_9);

    repair_program(&mb);

    /* After repair, src_reg should be one of the live regs (6, 7, 8) */
    int src = mb.insns[mb.header_len].src_reg;
    CHECK(src == 6 || src == 7 || src == 8,
          "uninit reg should be replaced with live reg");
    PASS();
}

/* ── Test: repair fixes stack offset out of range ────────────────── */

static void test_repair_stack_offset(void)
{
    TEST("repair_program fixes out-of-range stack offset");
    struct mutation_buf mb;
    build_test_program(&mb, 3);

    /* STX with offset = 0 (out of range, should be negative) */
    mb.insns[mb.header_len] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, BPF_REG_6, 0);

    repair_program(&mb);

    int16_t off = mb.insns[mb.header_len].off;
    CHECK(off <= -8 && off >= -504, "stack offset should be in [-504, -8]");
    CHECK((off & 7) == 0, "stack offset should be 8-byte aligned");
    PASS();
}

/* ── Test: repatch_jumps produces valid forward offsets ───────────── */

static void test_repatch_jumps(void)
{
    TEST("repatch_jumps produces valid forward offsets");
    struct mutation_buf mb;
    build_test_program(&mb, 10);

    /* Insert some jumps in the body */
    mb.insns[mb.header_len + 2] = BPF_JMP_IMM(BPF_JGT, BPF_REG_6, 100, 0);
    mb.insns[mb.header_len + 5] = BPF_JMP32_IMM(BPF_JEQ, BPF_REG_7, 0, 0);

    struct rng_state rng;
    rng_init(&rng, 42);
    repatch_jumps(&mb, &rng);

    /* Check all jump offsets are valid */
    for (int i = mb.header_len; i < mb.body_end; i++) {
        uint8_t cls = mb.insns[i].code & 0x07;
        uint8_t op = mb.insns[i].code & 0xf0;
        if ((cls == BPF_JMP || cls == BPF_JMP32) &&
            op != BPF_JA && op != BPF_CALL && op != BPF_EXIT) {
            int16_t off = mb.insns[i].off;
            int max_off = mb.body_end - i - 1;
            CHECK(off >= 0, "jump offset should be non-negative");
            CHECK(off <= max_off, "jump should not exceed body end");
            CHECK(off <= 10, "jump offset should be capped at 10");
        }
    }
    PASS();
}

/* ── Test: corpus push/pop ordering ──────────────────────────────── */

static void test_corpus_ordering(void)
{
    TEST("corpus push/pop ordered by coverage_size");
    static struct corpus c;
    corpus_init(&c);

    /* Create 3 dummy programs with different coverage */
    struct bpf_insn dummy[4] = {
        BPF_MOV64_IMM(BPF_REG_0, 0),
        BPF_EXIT_INSN(),
    };

    corpus_push(&c, dummy, 2, 1, 1, 0, 100, 10);   /* cov=10 */
    corpus_push(&c, dummy, 2, 1, 1, 0, 200, 50);   /* cov=50 */
    corpus_push(&c, dummy, 2, 1, 1, 0, 300, 30);   /* cov=30 */

    CHECK(c.size == 3, "corpus should have 3 entries");

    /* Pop returns highest coverage (cov=50), reused until exhausted */
    struct corpus_entry *e1 = corpus_pop(&c);
    CHECK(e1 != NULL, "pop should return entry");
    CHECK(e1->coverage_size == 50, "first pop should be cov=50");

    /* Exhaust cov=50: already used once, need 24 more to hit 25 */
    for (int i = 0; i < 24; i++)
        corpus_pop(&c);
    CHECK(c.size == 2, "cov=50 should be evicted after 25 uses");

    /* Now highest should be cov=30 */
    struct corpus_entry *e2 = corpus_pop(&c);
    CHECK(e2 != NULL, "second pop should return entry");
    CHECK(e2->coverage_size == 30, "after exhausting cov=50, next should be cov=30");

    PASS();
}

/* ── Test: corpus max uses eviction ──────────────────────────────── */

static void test_corpus_max_uses(void)
{
    TEST("corpus evicts entry after 25 uses");
    static struct corpus c;
    corpus_init(&c);

    struct bpf_insn dummy[4] = {
        BPF_MOV64_IMM(BPF_REG_0, 0),
        BPF_EXIT_INSN(),
    };

    corpus_push(&c, dummy, 2, 1, 1, 0, 100, 10);
    CHECK(c.size == 1, "should have 1 entry");

    /* Pop 24 times — should still be there */
    for (int i = 0; i < 24; i++) {
        struct corpus_entry *e = corpus_pop(&c);
        CHECK(e != NULL, "entry should still exist");
    }
    CHECK(c.size == 1, "entry should still be in corpus after 24 uses");

    /* 25th pop should evict it */
    corpus_pop(&c);
    CHECK(c.size == 0, "entry should be evicted after 25 uses");

    PASS();
}

/* ── Test: coverage bitmap new bit detection ─────────────────────── */

static void test_bitmap_new_bits(void)
{
    TEST("cov_bitmap_set detects new bits");
    struct cov_bitmap bm;
    cov_bitmap_init(&bm);

    CHECK(cov_bitmap_set(&bm, 0xffffffff81000100) == true, "first set should be new");
    CHECK(cov_bitmap_set(&bm, 0xffffffff81000100) == false, "second set should not be new");
    CHECK(cov_bitmap_set(&bm, 0xffffffff81000200) == true, "different PC should be new");
    CHECK(bm.total_bits_set == 2, "should have 2 bits set");
    PASS();
}

/* ── Test: fingerprint hashset dedup ─────────────────────────────── */

static void test_fingerprint_hashset(void)
{
    TEST("fp_hashset deduplicates fingerprints");
    struct fp_hashset fps;
    fp_hashset_init(&fps);

    CHECK(fp_hashset_insert(&fps, 0x12345678ABCDEF00ULL) == true, "first insert should be new");
    CHECK(fp_hashset_insert(&fps, 0x12345678ABCDEF00ULL) == false, "duplicate should not be new");
    CHECK(fp_hashset_insert(&fps, 0xDEADBEEFCAFEBABEULL) == true, "different fp should be new");
    CHECK(fps.count == 2, "should have 2 entries");
    PASS();
}

/* ── Test: full mutation pipeline doesn't crash ──────────────────── */

static void test_mutate_and_repair_smoke(void)
{
    TEST("mutate_and_repair runs without crash");
    static struct corpus c;
    corpus_init(&c);

    struct mutation_buf mb;
    build_test_program(&mb, 15);

    /* Push original to corpus (needed for SPLICE) */
    corpus_push(&c, mb.insns, mb.len, mb.header_len, mb.body_end, 0, 42, 10);

    struct rng_state rng;
    /* Run 100 iterations with different seeds */
    for (int i = 0; i < 100; i++) {
        struct mutation_buf mb2;
        build_test_program(&mb2, 15);
        rng_init(&rng, (uint64_t)(i + 1));
        mutate_and_repair(&mb2, &c, &rng);

        /* Basic sanity: length should be valid */
        CHECK(mb2.len > 0, "length should be positive");
        CHECK(mb2.len <= CORPUS_MAX_INSNS + 16, "length should not overflow");
        CHECK(mb2.header_len <= mb2.body_end, "header_len <= body_end");
        CHECK(mb2.body_end <= mb2.len, "body_end <= len");
    }
    PASS();
}

/* ── Test: header and footer preserved after mutations ───────────── */

static void test_header_footer_preserved(void)
{
    TEST("header and footer preserved after mutation");
    struct mutation_buf mb;
    build_test_program(&mb, 10);

    /* Save original header and footer */
    struct bpf_insn header_save[4];
    memcpy(header_save, mb.insns, mb.header_len * sizeof(struct bpf_insn));

    static struct corpus c;
    corpus_init(&c);

    struct rng_state rng;
    rng_init(&rng, 123);

    /* Apply several mutations */
    for (int i = 0; i < 5; i++) {
        apply_mutation(&mb, &c, &rng);
    }
    repair_program(&mb);
    repatch_jumps(&mb, &rng);

    /* Header should be unchanged */
    for (int i = 0; i < mb.header_len; i++) {
        CHECK(memcmp(&mb.insns[i], &header_save[i], sizeof(struct bpf_insn)) == 0,
              "header instruction should be preserved");
    }

    /* Footer: last insn should be EXIT */
    CHECK(mb.insns[mb.len - 1].code == (BPF_JMP | BPF_EXIT),
          "last instruction should be EXIT");

    PASS();
}

/* ── Test: ALU32_CHAIN inserts 2-4 ALU32/ALU64 instructions ──────── */

static void test_alu32_chain(void)
{
    TEST("ALU32_CHAIN inserts 2-4 ALU insns");
    struct mutation_buf mb;
    build_test_program(&mb, 5);
    int orig_len = mb.len;

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_alu32_chain(&mb, &rng);

    int added = mb.len - orig_len;
    CHECK(added >= 2 && added <= 4, "should insert 2-4 instructions");

    /* Check that inserted instructions are ALU ops (any type) */
    int found_alu = 0;
    for (int i = mb.header_len; i < mb.body_end; i++) {
        uint8_t cls = mb.insns[i].code & 0x07;
        if (cls == BPF_ALU || cls == BPF_ALU64)
            found_alu++;
    }
    CHECK(found_alu >= 2, "should have at least 2 ALU insns in body");
    PASS();
}

/* ── Test: BRANCH_REFINE inserts a conditional branch ────────────── */

static void test_branch_refine(void)
{
    TEST("BRANCH_REFINE inserts a conditional branch");
    struct mutation_buf mb;
    build_test_program(&mb, 5);
    int orig_len = mb.len;

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_branch_refine(&mb, &rng);

    CHECK(mb.len == orig_len + 1, "should insert exactly 1 instruction");

    /* Find the inserted branch */
    int found_jmp = 0;
    for (int i = mb.header_len; i < mb.body_end; i++) {
        uint8_t cls = mb.insns[i].code & 0x07;
        uint8_t op = mb.insns[i].code & 0xf0;
        if ((cls == BPF_JMP || cls == BPF_JMP32) &&
            op != BPF_JA && op != BPF_CALL && op != BPF_EXIT)
            found_jmp++;
    }
    CHECK(found_jmp >= 1, "should have at least 1 conditional branch in body");
    PASS();
}

/* ── Test: CONVERGE_PATHS inserts diamond pattern ────────────────── */

static void test_converge_paths(void)
{
    TEST("CONVERGE_PATHS inserts diamond if-else-merge");
    struct mutation_buf mb;
    build_test_program(&mb, 5);
    int orig_len = mb.len;

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_converge_paths(&mb, &rng);

    int added = mb.len - orig_len;
    CHECK(added >= 4 && added <= 8,
          "should insert 4-8 instructions (cond + path_b + JA + path_a)");

    /* Find conditional branch and JA in body */
    int found_cond = 0, found_ja = 0;
    for (int i = mb.header_len; i < mb.body_end; i++) {
        uint8_t cls = mb.insns[i].code & 0x07;
        uint8_t op = mb.insns[i].code & 0xf0;
        if ((cls == BPF_JMP || cls == BPF_JMP32) &&
            op != BPF_JA && op != BPF_CALL && op != BPF_EXIT) {
            /* Conditional branch should have positive offset */
            CHECK(mb.insns[i].off > 0,
                  "conditional branch should have positive offset");
            found_cond++;
        }
        if (cls == BPF_JMP && op == BPF_JA) {
            CHECK(mb.insns[i].off > 0,
                  "JA should have positive offset (skip path_a)");
            found_ja++;
        }
    }
    CHECK(found_cond >= 1, "should have at least 1 conditional branch");
    CHECK(found_ja >= 1, "should have at least 1 JA (unconditional jump)");
    PASS();
}

/* ── Test: REFINE_CHAIN inserts cascading conditional branches ───── */

static void test_refine_chain(void)
{
    TEST("REFINE_CHAIN inserts 2-4 cascading branches");
    struct mutation_buf mb;
    build_test_program(&mb, 8);
    int orig_len = mb.len;

    struct rng_state rng;
    rng_init(&rng, 42);
    mutate_refine_chain(&mb, &rng);

    int added = mb.len - orig_len;
    CHECK(added >= 2 && added <= 4,
          "should insert 2-4 conditional branches");

    /* Find consecutive conditional jumps in the body */
    int max_consec = 0, cur_consec = 0;
    for (int i = mb.header_len; i < mb.body_end; i++) {
        uint8_t cls = mb.insns[i].code & 0x07;
        uint8_t op = mb.insns[i].code & 0xf0;
        if ((cls == BPF_JMP || cls == BPF_JMP32) &&
            op != BPF_JA && op != BPF_CALL && op != BPF_EXIT) {
            cur_consec++;
            if (cur_consec > max_consec)
                max_consec = cur_consec;
        } else {
            cur_consec = 0;
        }
    }
    CHECK(max_consec >= 2, "should have at least 2 consecutive conditional branches");

    /* Verify the first branch in the chain has the largest offset
     * (all taken paths converge at chain end) */
    int chain_start = -1;
    for (int i = mb.header_len; i < mb.body_end; i++) {
        uint8_t cls = mb.insns[i].code & 0x07;
        uint8_t op = mb.insns[i].code & 0xf0;
        if ((cls == BPF_JMP || cls == BPF_JMP32) &&
            op != BPF_JA && op != BPF_CALL && op != BPF_EXIT) {
            chain_start = i;
            break;
        }
    }
    if (chain_start >= 0 && added >= 2) {
        /* First jump should have offset >= 1 (skip at least the 2nd jump) */
        CHECK(mb.insns[chain_start].off >= 1,
              "first chain branch should skip remaining chain");
    }

    PASS();
}

/* ── Test: CONVERGE_PATHS multi-register mode ────────────────────── */

static void test_converge_multi_reg(void)
{
    TEST("CONVERGE_PATHS multi-register mode works");

    /* Run many times to hit the 30% multi-reg path */
    int multi_reg_count = 0;
    int total = 0;

    for (int seed = 0; seed < 200; seed++) {
        struct mutation_buf mb;
        build_test_program(&mb, 8);

        struct rng_state rng;
        rng_init(&rng, (uint64_t)(seed + 1000));
        mutate_converge_paths(&mb, &rng);

        if (mb.len <= 8 + 2 + 4)  /* didn't insert (shouldn't happen) */
            continue;
        total++;

        /* Find JA instruction — PATH_B is before JA, PATH_A is after */
        int ja_pos = -1;
        for (int i = mb.header_len; i < mb.body_end; i++) {
            uint8_t cls = mb.insns[i].code & 0x07;
            uint8_t op = mb.insns[i].code & 0xf0;
            if (cls == BPF_JMP && op == BPF_JA) {
                ja_pos = i;
                break;
            }
        }
        if (ja_pos < 0) continue;

        /* PATH_B = insns between cond branch and JA
         * PATH_A = insns after JA
         * Check if they use different dst registers */
        int path_b_reg = -1, path_a_reg = -1;
        if (ja_pos - 1 >= mb.header_len) {
            /* First PATH_B insn is one before JA (or earlier) */
            /* Look at the insn just after the cond branch */
            int cond_pos = -1;
            for (int i = mb.header_len; i < ja_pos; i++) {
                uint8_t cls = mb.insns[i].code & 0x07;
                uint8_t op = mb.insns[i].code & 0xf0;
                if ((cls == BPF_JMP || cls == BPF_JMP32) &&
                    op != BPF_JA && op != BPF_CALL && op != BPF_EXIT) {
                    cond_pos = i;
                    break;
                }
            }
            if (cond_pos >= 0 && cond_pos + 1 < ja_pos)
                path_b_reg = mb.insns[cond_pos + 1].dst_reg;
        }
        if (ja_pos + 1 < mb.body_end)
            path_a_reg = mb.insns[ja_pos + 1].dst_reg;

        if (path_b_reg >= 0 && path_a_reg >= 0 && path_b_reg != path_a_reg)
            multi_reg_count++;
    }

    /* Should hit multi-reg roughly 30% of the time (expect 20-80 out of ~200) */
    CHECK(total > 0, "at least some CONVERGE_PATHS should succeed");
    CHECK(multi_reg_count > 0, "multi-register mode should trigger at least once");
    CHECK(multi_reg_count < total, "should not ALWAYS be multi-register");

    PASS();
}

/* ── Test: repatch_jumps handles BPF_JA ──────────────────────────── */

static void test_repatch_ja(void)
{
    TEST("repatch_jumps patches BPF_JA offsets");
    struct mutation_buf mb;
    build_test_program(&mb, 10);

    /* Insert a JA with offset=0 in the body */
    mb.insns[mb.header_len + 3] = BPF_JMP_A(0);

    struct rng_state rng;
    rng_init(&rng, 42);
    repatch_jumps(&mb, &rng);

    /* JA should now have a valid forward offset */
    int16_t off = mb.insns[mb.header_len + 3].off;
    int max_off = mb.body_end - (mb.header_len + 3) - 1;
    CHECK(off >= 0, "JA offset should be non-negative");
    CHECK(off <= max_off, "JA should not jump past body end");
    PASS();
}

/* ── Main ────────────────────────────────────────────────────────── */

int main(void)
{
    printf("=== Mutation Engine Unit Tests ===\n\n");

    printf("[Mutation operators]\n");
    test_insert_length();
    test_delete_length();
    test_replace_length();
    test_delete_min_body();
    test_swap_preserves_length();
    test_imm_flip();
    test_imm_boundary();
    test_alu32_chain();
    test_branch_refine();
    test_converge_paths();
    test_refine_chain();
    test_converge_multi_reg();

    printf("\n[Repair]\n");
    test_repair_div_by_zero();
    test_repair_mod_by_zero();
    test_repair_uninit_reg();
    test_repair_stack_offset();

    printf("\n[Jump repatch]\n");
    test_repatch_jumps();
    test_repatch_ja();

    printf("\n[Corpus]\n");
    test_corpus_ordering();
    test_corpus_max_uses();

    printf("\n[Coverage]\n");
    test_bitmap_new_bits();
    test_fingerprint_hashset();

    printf("\n[Integration]\n");
    test_mutate_and_repair_smoke();
    test_header_footer_preserved();

    printf("\n=== Results: %d passed, %d failed ===\n",
           tests_passed, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
