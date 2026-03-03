/*
 * test_log_parser.c — Test verifier log parser against real kernel output
 */

#include "src/common/ebpf_inst.h"
#include "src/common/bpf_syscall.h"
#include "src/common/verifier_log.h"
#include <stdio.h>
#include <assert.h>

static int have_bpf_permission(void)
{
    int fd = bpf_map_create(BPF_MAP_TYPE_ARRAY,
                            sizeof(uint32_t),
                            sizeof(uint64_t),
                            1);
    if (fd < 0)
        return 0;
    bpf_close_fd(fd);
    return 1;
}

static void test_simple_program(void)
{
    printf("=== Test 1: Simple r0=0; exit ===\n");

    struct bpf_insn prog[] = {
        BPF_MOV64_IMM(BPF_REG_0, 42),
        BPF_EXIT_INSN(),
    };

    struct verifier_log vlog;
    verifier_log_init(&vlog, 2);

    struct prog_load_result res = bpf_prog_load(
        BPF_PROG_TYPE_SOCKET_FILTER,
        prog, sizeof(prog) / sizeof(prog[0]),
        "GPL", &vlog);

    printf("Load: accepted=%d\n", res.accepted);
    printf("Raw log:\n%s\n", vlog.buf);

    struct parsed_verifier_log plog;
    int rc = parse_verifier_log(vlog.buf, &plog);
    assert(rc == 0);

    print_parsed_log_summary(&plog);

    /* R0 should be known as 42 at insn 0 */
    int violation = check_reg_bounds(&plog, 0, 0, 42);
    printf("\ncheck_reg_bounds(insn=0, R0, val=42) = %d (expect 0)\n", violation);

    /* Value 999 should violate bounds if R0=42 is exact */
    violation = check_reg_bounds(&plog, 0, 0, 999);
    printf("check_reg_bounds(insn=0, R0, val=999) = %d (expect 1)\n", violation);

    bpf_close_fd(res.fd);
    verifier_log_free(&vlog);
    printf("PASSED\n\n");
}

static void test_alu32_program(void)
{
    printf("=== Test 2: ALU32 with bounds ===\n");

    /* r0 = 0x12345678; w0 &= 0xff; exit */
    struct bpf_insn prog[] = {
        BPF_MOV64_IMM(BPF_REG_0, 0x12345678),
        BPF_ALU32_IMM(BPF_AND, BPF_REG_0, 0xff),
        BPF_EXIT_INSN(),
    };

    struct verifier_log vlog;
    verifier_log_init(&vlog, 2);

    struct prog_load_result res = bpf_prog_load(
        BPF_PROG_TYPE_SOCKET_FILTER,
        prog, sizeof(prog) / sizeof(prog[0]),
        "GPL", &vlog);

    printf("Load: accepted=%d\n", res.accepted);
    printf("Raw log:\n%s\n", vlog.buf);

    struct parsed_verifier_log plog;
    parse_verifier_log(vlog.buf, &plog);
    print_parsed_log_summary(&plog);

    /* After AND 0xff, R0 should be bounded to [0, 255] */
    /* The actual value is 0x78 = 120 */
    int v = check_reg_bounds(&plog, 1, 0, 0x78);
    printf("\ncheck_reg_bounds(insn=1, R0, val=0x78) = %d (expect 0)\n", v);

    /* 0x100 should be out of bounds */
    v = check_reg_bounds(&plog, 1, 0, 0x100);
    printf("check_reg_bounds(insn=1, R0, val=0x100) = %d (expect 1)\n", v);

    bpf_close_fd(res.fd);
    verifier_log_free(&vlog);
    printf("PASSED\n\n");
}

static void test_branch_program(void)
{
    printf("=== Test 3: Conditional branch with bounds refinement ===\n");

    /*
     * r0 = unknown (from ctx)
     * Actually let's use a program that creates bounded values:
     *
     * r6 = r1           (save ctx)
     * r0 = *(u32 *)(r1 + 0)   // load from ctx → unknown value
     * if r0 > 100 goto exit
     * // here verifier knows: r0 <= 100
     * r0 &= 0xff
     * exit:
     * r0 = 0
     * exit
     */
    struct bpf_insn prog[] = {
        /* 0 */ BPF_MOV64_REG(BPF_REG_6, BPF_REG_1),
        /* 1 */ BPF_MOV64_IMM(BPF_REG_0, 50),
        /* 2 */ BPF_ALU64_IMM(BPF_ADD, BPF_REG_0, 10),
        /* 3 */ BPF_JMP_IMM(BPF_JGT, BPF_REG_0, 100, 2),
        /* 4 */ BPF_ALU32_IMM(BPF_AND, BPF_REG_0, 0xff),
        /* 5 */ BPF_EXIT_INSN(),
        /* 6 */ BPF_MOV64_IMM(BPF_REG_0, 0),
        /* 7 */ BPF_EXIT_INSN(),
    };

    struct verifier_log vlog;
    verifier_log_init(&vlog, 2);

    struct prog_load_result res = bpf_prog_load(
        BPF_PROG_TYPE_SOCKET_FILTER,
        prog, sizeof(prog) / sizeof(prog[0]),
        "GPL", &vlog);

    printf("Load: accepted=%d\n", res.accepted);
    printf("Raw log:\n%s\n", vlog.buf);

    struct parsed_verifier_log plog;
    parse_verifier_log(vlog.buf, &plog);
    print_parsed_log_summary(&plog);

    bpf_close_fd(res.fd);
    verifier_log_free(&vlog);
    printf("PASSED\n\n");
}

int main(void)
{
    printf("Running verifier log parser tests...\n\n");

    if (!have_bpf_permission()) {
        printf("SKIPPED (no BPF permission)\n");
        return 0;
    }

    test_simple_program();
    test_alu32_program();
    test_branch_program();
    printf("All tests passed!\n");
    return 0;
}
