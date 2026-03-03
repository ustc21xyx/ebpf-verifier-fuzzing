/*
 * test_soundness_witness.c — Unit tests for 32-bit witness oracle builder
 *
 * Pure unit tests: no BPF syscalls required.
 */

#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <limits.h>

#include "src/common/ebpf_inst.h"
#include "src/common/verifier_log.h"
#include "src/verifier/soundness_witness.h"

static void test_find_witness_candidate_u32_order(void)
{
    struct parsed_verifier_log plog;
    memset(&plog, 0, sizeof(plog));

    plog.num_insns = 1;
    plog.insns[0].valid = true;
    plog.insns[0].insn_idx = 4;

    struct reg_state *rs = &plog.insns[0].regs[6];
    memset(rs, 0, sizeof(*rs));
    rs->present = true;
    rs->type = REG_SCALAR_VALUE;
    rs->smin_value = -100;
    rs->smax_value = 100;
    rs->umin_value = 0;
    rs->umax_value = UINT64_MAX;
    rs->s32_min_value = -100;
    rs->s32_max_value = 100;
    rs->u32_min_value = 200;
    rs->u32_max_value = 100;  /* inversion */
    rs->explicit_32bit = true;
    rs->tnum_value = 0;
    rs->tnum_mask = UINT64_MAX;

    struct witness_candidate cand;
    int rc = find_witness_candidate(&plog, &cand);
    assert(rc == 0);
    assert(cand.insn_idx == 4);
    assert(cand.reg_num == 6);
    assert((cand.wf_flags & WF_U32_ORDER) != 0);
    assert(cand.u32_min == 200);
    assert(cand.u32_max == 100);
}

static void test_build_marker_witness_program(void)
{
    struct bpf_insn orig[] = {
        BPF_MOV64_IMM(BPF_REG_6, 123),
        BPF_EXIT_INSN(),
    };

    struct witness_candidate cand = {
        .insn_idx = 2,      /* include EXIT in prefix so it gets patched */
        .reg_num = BPF_REG_6,
        .wf_flags = WF_U32_ORDER,
        .u32_min = 200,
        .u32_max = 100,
        .s32_min = -100,
        .s32_max = 100,
    };

    struct bpf_prog_builder pb;
    int rc = build_witness_program(orig, 2, &cand, WITNESS_MARKER_RETVAL, &pb);
    assert(rc == 0);
    assert(pb.len == 9);

    /* EXIT in prefix should be patched to JA to guard start (index 2). */
    assert(pb.insns[1].code == (BPF_JMP | BPF_JA));
    assert(pb.insns[1].off == 0);

    /* Guard must use JMP32 on the target register. */
    assert(pb.insns[2].code == (BPF_JMP32 | BPF_JLT | BPF_K));
    assert(pb.insns[2].dst_reg == BPF_REG_6);
    assert(pb.insns[3].code == (BPF_JMP32 | BPF_JGT | BPF_K));
    assert(pb.insns[3].dst_reg == BPF_REG_6);

    /* Marker sink returns 1; safe path returns 0. */
    assert(pb.insns[5].code == (BPF_ALU64 | BPF_MOV | BPF_K));
    assert(pb.insns[5].dst_reg == BPF_REG_0);
    assert(pb.insns[5].imm == 1);
    assert(pb.insns[7].code == (BPF_ALU64 | BPF_MOV | BPF_K));
    assert(pb.insns[7].dst_reg == BPF_REG_0);
    assert(pb.insns[7].imm == 0);
}

static void test_build_illegal_witness_program(void)
{
    struct bpf_insn orig[] = {
        BPF_MOV64_IMM(BPF_REG_6, 123),
        BPF_EXIT_INSN(),
    };

    struct witness_candidate cand = {
        .insn_idx = 2,
        .reg_num = BPF_REG_6,
        .wf_flags = WF_U32_ORDER,
        .u32_min = 200,
        .u32_max = 100,
        .s32_min = -100,
        .s32_max = 100,
    };

    struct bpf_prog_builder pb;
    int rc = build_witness_program(orig, 2, &cand, WITNESS_ILLEGAL_SINK, &pb);
    assert(rc == 0);
    assert(pb.len == 10);

    /* Illegal sink writes R10 = 0. */
    assert(pb.insns[5].code == (BPF_ALU64 | BPF_MOV | BPF_K));
    assert(pb.insns[5].dst_reg == BPF_REG_10);
    assert(pb.insns[5].imm == 0);

    /* Then sets marker retval = 1 on sink path. */
    assert(pb.insns[6].code == (BPF_ALU64 | BPF_MOV | BPF_K));
    assert(pb.insns[6].dst_reg == BPF_REG_0);
    assert(pb.insns[6].imm == 1);
}

int main(void)
{
    printf("=== Soundness Witness Unit Tests ===\n");
    test_find_witness_candidate_u32_order();
    test_build_marker_witness_program();
    test_build_illegal_witness_program();
    printf("All soundness witness tests passed!\n");
    return 0;
}

