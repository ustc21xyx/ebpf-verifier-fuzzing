/*
 * jit_diff.h — JIT Differential Testing Oracle
 *
 * Reference: Jitterbug (OSDI'20) — interpreter as reference impl
 *            BpfChecker (CCS'24) §4.2 — differential testing approach
 *
 * Strategy:
 *   Mode A: JIT harden=0 vs JIT harden=2 (constant blinding)
 *     - Always available on kernels with CONFIG_BPF_JIT
 *     - Detects bugs in JIT constant blinding (XOR-encoding immediates)
 *     - Both run through JIT, so semantics should be identical
 *
 *   Mode B: Interpreter vs JIT (requires CONFIG_BPF_JIT_ALWAYS_ON=n)
 *     - Toggle bpf_jit_enable between 0 and 1
 *     - Detects JIT codegen bugs vs interpreter reference
 *     - Most powerful oracle but requires custom kernel
 *
 * Comparison points:
 *   1. Return value (retval from PROG_TEST_RUN)
 *   2. Map side effects (oracle map values after execution)
 */

#ifndef JIT_DIFF_H
#define JIT_DIFF_H

#include "src/common/ebpf_inst.h"
#include "src/common/bpf_syscall.h"
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>

/* ── JIT differential testing config ─────────────────────────────── */

enum jit_diff_mode {
    JIT_DIFF_HARDEN,       /* harden=0 vs harden=2 (always available) */
    JIT_DIFF_INTERP_JIT,   /* interpreter vs JIT (needs custom kernel) */
};

struct jit_diff_result {
    bool     divergence;         /* true if execution results differ */
    uint32_t retval_a;           /* return value from mode A */
    uint32_t retval_b;           /* return value from mode B */
    int      map_divergences;    /* number of map entries that differ */
    bool     load_a_ok;          /* program loaded OK in mode A */
    bool     load_b_ok;          /* program loaded OK in mode B */
    bool     run_a_ok;           /* PROG_TEST_RUN OK in mode A */
    bool     run_b_ok;           /* PROG_TEST_RUN OK in mode B */
};

/* ── Sysctl helpers ──────────────────────────────────────────────── */

static inline int sysctl_read_int(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int val = -1;
    if (fscanf(f, "%d", &val) != 1)
        val = -1;
    fclose(f);
    return val;
}

static inline int sysctl_write_int(const char *path, int val)
{
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    if (fprintf(f, "%d\n", val) < 0) { fclose(f); return -1; }
    if (fclose(f) != 0) return -1;  /* catches I/O errors at flush */
    return 0;
}

#define SYSCTL_JIT_ENABLE  "/proc/sys/net/core/bpf_jit_enable"
#define SYSCTL_JIT_HARDEN  "/proc/sys/net/core/bpf_jit_harden"

/* ── Check available JIT diff modes ──────────────────────────────── */

static inline bool jit_diff_harden_available(void)
{
    /* Try toggling bpf_jit_harden to verify it's writable */
    int orig = sysctl_read_int(SYSCTL_JIT_HARDEN);
    if (orig < 0) return false;

    int test_val = (orig == 0) ? 2 : 0;
    if (sysctl_write_int(SYSCTL_JIT_HARDEN, test_val) != 0)
        return false;

    /* Restore original */
    sysctl_write_int(SYSCTL_JIT_HARDEN, orig);
    return true;
}

static inline bool jit_diff_interp_available(void)
{
    /* Try toggling bpf_jit_enable to 0 (interpreter) */
    int orig = sysctl_read_int(SYSCTL_JIT_ENABLE);
    if (orig < 0) return false;

    if (sysctl_write_int(SYSCTL_JIT_ENABLE, 0) != 0) {
        /* EINVAL means CONFIG_BPF_JIT_ALWAYS_ON=y → no interpreter */
        return false;
    }

    /* Restore */
    sysctl_write_int(SYSCTL_JIT_ENABLE, orig);
    return true;
}

/* ── Core differential test ──────────────────────────────────────── */

/*
 * Run JIT differential test on a program.
 *
 * For HARDEN mode:
 *   A = load+run with bpf_jit_harden=0
 *   B = load+run with bpf_jit_harden=2
 *
 * For INTERP_JIT mode:
 *   A = load+run with bpf_jit_enable=0 (interpreter)
 *   B = load+run with bpf_jit_enable=1 (JIT)
 *
 * Both use identical input data and compare return values.
 * If oracle_map_fd >= 0, also compares map side effects.
 */
static inline struct jit_diff_result
run_jit_diff_test(const struct bpf_insn *insns, int insn_cnt,
                  int oracle_map_fd, int num_oracle_keys,
                  enum jit_diff_mode mode,
                  enum bpf_prog_type prog_type)
{
    struct jit_diff_result res = {0};
    const char *sysctl_path;
    int val_a, val_b;

    if (mode == JIT_DIFF_HARDEN) {
        sysctl_path = SYSCTL_JIT_HARDEN;
        val_a = 0;  /* unhardened */
        val_b = 2;  /* hardened (constant blinding for all) */
    } else {
        sysctl_path = SYSCTL_JIT_ENABLE;
        val_a = 0;  /* interpreter */
        val_b = 1;  /* JIT */
    }

    /* Save original sysctl value */
    int orig_val = sysctl_read_int(sysctl_path);

    /* ── Mode A ──────────────────────────────────────────────── */
    sysctl_write_int(sysctl_path, val_a);

    struct verifier_log vlog_a;
    verifier_log_init(&vlog_a, 0);  /* no verbose log needed */

    struct prog_load_result load_a = bpf_prog_load(
        prog_type, insns, insn_cnt, "GPL", &vlog_a);
    verifier_log_free(&vlog_a);

    res.load_a_ok = load_a.accepted;
    if (!load_a.accepted)
        goto restore;

    /* Clear oracle map before run A */
    if (oracle_map_fd >= 0) {
        for (int k = 0; k < num_oracle_keys; k++) {
            uint32_t key = (uint32_t)k;
            uint64_t zero = 0;
            bpf_map_update_elem(oracle_map_fd, &key, &zero, 0);
        }
    }

    uint8_t data_a[64] = {0};
    struct prog_test_run_result tr_a = bpf_prog_test_run(
        load_a.fd, data_a, sizeof(data_a), NULL, NULL, 1);

    res.run_a_ok = (tr_a.err == 0);
    res.retval_a = tr_a.retval;

    /* Read oracle map values from run A */
    uint64_t map_vals_a[64] = {0};
    if (oracle_map_fd >= 0 && res.run_a_ok) {
        for (int k = 0; k < num_oracle_keys && k < 64; k++) {
            uint32_t key = (uint32_t)k;
            bpf_map_lookup_elem(oracle_map_fd, &key, &map_vals_a[k]);
        }
    }

    bpf_close_fd(load_a.fd);

    /* ── Mode B ──────────────────────────────────────────────── */
    sysctl_write_int(sysctl_path, val_b);

    struct verifier_log vlog_b;
    verifier_log_init(&vlog_b, 0);

    struct prog_load_result load_b = bpf_prog_load(
        prog_type, insns, insn_cnt, "GPL", &vlog_b);
    verifier_log_free(&vlog_b);

    res.load_b_ok = load_b.accepted;
    if (!load_b.accepted)
        goto restore;

    /* Clear oracle map before run B */
    if (oracle_map_fd >= 0) {
        for (int k = 0; k < num_oracle_keys; k++) {
            uint32_t key = (uint32_t)k;
            uint64_t zero = 0;
            bpf_map_update_elem(oracle_map_fd, &key, &zero, 0);
        }
    }

    uint8_t data_b[64] = {0};
    struct prog_test_run_result tr_b = bpf_prog_test_run(
        load_b.fd, data_b, sizeof(data_b), NULL, NULL, 1);

    res.run_b_ok = (tr_b.err == 0);
    res.retval_b = tr_b.retval;

    /* Read oracle map values from run B */
    uint64_t map_vals_b[64] = {0};
    if (oracle_map_fd >= 0 && res.run_b_ok) {
        for (int k = 0; k < num_oracle_keys && k < 64; k++) {
            uint32_t key = (uint32_t)k;
            bpf_map_lookup_elem(oracle_map_fd, &key, &map_vals_b[k]);
        }
    }

    bpf_close_fd(load_b.fd);

    /* ── Compare ─────────────────────────────────────────────── */
    if (res.run_a_ok && res.run_b_ok) {
        if (res.retval_a != res.retval_b)
            res.divergence = true;

        /* Compare map values */
        if (oracle_map_fd >= 0) {
            for (int k = 0; k < num_oracle_keys && k < 64; k++) {
                if (map_vals_a[k] != map_vals_b[k]) {
                    res.map_divergences++;
                    res.divergence = true;
                }
            }
        }
    }

restore:
    /* Restore original sysctl value */
    if (orig_val >= 0)
        sysctl_write_int(sysctl_path, orig_val);

    return res;
}

#endif /* JIT_DIFF_H */
