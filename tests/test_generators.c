/*
 * test_generators.c — Test that generators produce valid BPF programs
 */

#include "src/common/ebpf_inst.h"
#include "src/common/bpf_syscall.h"
#include "src/generators/generator.h"
#include <stdio.h>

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

static void test_generator(const char *name, generator_fn gen, int iters)
{
    printf("=== Testing %s (%d iterations) ===\n", name, iters);

    int accepted = 0, rejected = 0;

    for (int i = 0; i < iters; i++) {
        struct gen_config cfg;
        gen_config_default(&cfg);
        cfg.seed = i + 1;
        cfg.oracle_map_fd = -1;  /* no oracle for this test */

        struct gen_result result;
        struct rng_state rng;
        rng_init(&rng, cfg.seed);

        int rc = gen(&cfg, &result, &rng);
        if (rc != 0) {
            printf("  [%d] generator returned error %d\n", i, rc);
            continue;
        }

        struct verifier_log vlog;
        verifier_log_init(&vlog, 1);

        struct prog_load_result res = bpf_prog_load(
            BPF_PROG_TYPE_SOCKET_FILTER,
            result.prog.insns, result.prog.len,
            "GPL", &vlog);

        if (res.accepted) {
            accepted++;
            bpf_close_fd(res.fd);
        } else {
            rejected++;
            if (rejected <= 3) {
                printf("  [%d] REJECTED (%d insns): %s\n",
                       i, result.prog.len,
                       vlog.buf ? vlog.buf : "no log");
            }
        }

        verifier_log_free(&vlog);
    }

    float rate = (float)accepted / (accepted + rejected) * 100.0f;
    printf("  Result: %d accepted, %d rejected (%.1f%% accept rate)\n\n",
           accepted, rejected, rate);
}

static void test_generator_with_oracle(const char *name, generator_fn gen)
{
    printf("=== Testing %s with oracle map ===\n", name);

    /* Create oracle map */
    int map_fd = bpf_create_oracle_map(64);
    if (map_fd < 0) {
        perror("  Failed to create oracle map");
        return;
    }

    struct gen_config cfg;
    gen_config_default(&cfg);
    cfg.seed = 42;
    cfg.oracle_map_fd = map_fd;

    struct gen_result result;
    struct rng_state rng;
    rng_init(&rng, cfg.seed);

    gen(&cfg, &result, &rng);

    printf("  Generated %d insns, %d oracle points\n",
           result.prog.len, result.num_oracle_points);

    struct verifier_log vlog;
    verifier_log_init(&vlog, 2);

    struct prog_load_result res = bpf_prog_load(
        BPF_PROG_TYPE_SOCKET_FILTER,
        result.prog.insns, result.prog.len,
        "GPL", &vlog);

    printf("  Load: accepted=%d\n", res.accepted);
    if (!res.accepted) {
        printf("  Verifier log:\n%.500s\n", vlog.buf ? vlog.buf : "none");
    }

    if (res.accepted) {
        /* Run the program */
        uint8_t dummy_data[14] = {0};  /* minimal ethernet frame */
        struct prog_test_run_result tr = bpf_prog_test_run(
            res.fd, dummy_data, sizeof(dummy_data), NULL, NULL, 1);

        printf("  test_run: err=%d retval=%u\n", tr.err, tr.retval);

        /* Read oracle values */
        for (int i = 0; i < result.num_oracle_points; i++) {
            uint32_t key = result.oracle_map_keys[i];
            uint64_t value = 0;
            if (bpf_map_lookup_elem(map_fd, &key, &value) == 0) {
                printf("  Oracle[%d]: insn=%d R%d = 0x%lx (%ld)\n",
                       i, result.oracle_insn_idxs[i],
                       result.oracle_reg_nums[i],
                       value, (int64_t)value);
            }
        }

        bpf_close_fd(res.fd);
    }

    verifier_log_free(&vlog);
    close(map_fd);
    printf("  DONE\n\n");
}

int main(void)
{
    printf("Running generator tests...\n\n");

    if (!have_bpf_permission()) {
        printf("SKIPPED (no BPF permission)\n");
        return 0;
    }

    test_generator("gen_alu32_bitwise", gen_alu32_bitwise, 100);
    test_generator("gen_32_64_boundary", gen_32_64_boundary, 100);

    test_generator_with_oracle("gen_alu32_bitwise", gen_alu32_bitwise);
    test_generator_with_oracle("gen_32_64_boundary", gen_32_64_boundary);

    printf("All generator tests done!\n");
    return 0;
}
