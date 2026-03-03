/*
 * bpf_syscall.h — Wrappers around the bpf() syscall
 *
 * Provides convenient C functions for:
 *   - MAP_CREATE / MAP_UPDATE / MAP_LOOKUP / MAP_DELETE / MAP_FREEZE
 *   - PROG_LOAD (with verifier log capture)
 *   - PROG_TEST_RUN
 */

#ifndef BPF_SYSCALL_H
#define BPF_SYSCALL_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <linux/bpf.h>

/* ── Raw syscall ─────────────────────────────────────────────────── */

static inline int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr,
                          unsigned int size)
{
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

/* ── Verifier log buffer ─────────────────────────────────────────── */

#define DEFAULT_LOG_BUF_SIZE  (1 << 20)  /* 1 MiB */
#define MAX_LOG_BUF_SIZE      (1 << 24)  /* 16 MiB */

struct verifier_log {
    char   *buf;
    size_t  size;
    int     level;    /* 0=none, 1=basic, 2=verbose (with register states) */
};

static inline int verifier_log_init(struct verifier_log *vlog, int level)
{
    vlog->level = level;
    if (level == 0) {
        vlog->buf = NULL;
        vlog->size = 0;
        return 0;
    }
    vlog->size = DEFAULT_LOG_BUF_SIZE;
    vlog->buf = (char *)malloc(vlog->size);
    if (!vlog->buf)
        return -ENOMEM;
    vlog->buf[0] = '\0';
    return 0;
}

static inline void verifier_log_free(struct verifier_log *vlog)
{
    free(vlog->buf);
    vlog->buf = NULL;
    vlog->size = 0;
}

static inline void verifier_log_reset(struct verifier_log *vlog)
{
    if (vlog->buf)
        vlog->buf[0] = '\0';
}

/* ── MAP operations ──────────────────────────────────────────────── */

static inline int bpf_map_create(enum bpf_map_type type,
                                 uint32_t key_size,
                                 uint32_t value_size,
                                 uint32_t max_entries)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type    = type;
    attr.key_size    = key_size;
    attr.value_size  = value_size;
    attr.max_entries = max_entries;
    return sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
}

static inline int bpf_map_create_flags(enum bpf_map_type type,
                                       uint32_t key_size,
                                       uint32_t value_size,
                                       uint32_t max_entries,
                                       uint32_t flags)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type    = type;
    attr.key_size    = key_size;
    attr.value_size  = value_size;
    attr.max_entries = max_entries;
    attr.map_flags   = flags;
    return sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
}

static inline int bpf_map_update_elem(int fd, const void *key,
                                      const void *value, uint64_t flags)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = fd;
    attr.key    = (uint64_t)(unsigned long)key;
    attr.value  = (uint64_t)(unsigned long)value;
    attr.flags  = flags;
    return sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
}

static inline int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = fd;
    attr.key    = (uint64_t)(unsigned long)key;
    attr.value  = (uint64_t)(unsigned long)value;
    return sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
}

static inline int bpf_map_delete_elem(int fd, const void *key)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = fd;
    attr.key    = (uint64_t)(unsigned long)key;
    return sys_bpf(BPF_MAP_DELETE_ELEM, &attr, sizeof(attr));
}

static inline int bpf_map_freeze(int fd)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = fd;
    return sys_bpf(BPF_MAP_FREEZE, &attr, sizeof(attr));
}

/* ── PROG_LOAD ───────────────────────────────────────────────────── */

/*
 * Load result: fd >= 0 on success (accepted), -1 on failure.
 * When vlog is provided with level > 0, verifier log is captured in vlog->buf.
 */
struct prog_load_result {
    int  fd;          /* program fd, or -1 on failure */
    int  err;         /* errno on failure */
    int  accepted;    /* 1 if verifier accepted */
};

static inline struct prog_load_result
bpf_prog_load(enum bpf_prog_type prog_type,
              const struct bpf_insn *insns,
              int insn_cnt,
              const char *license,
              struct verifier_log *vlog)
{
    struct prog_load_result res = { .fd = -1, .err = 0, .accepted = 0 };
    union bpf_attr attr;

    memset(&attr, 0, sizeof(attr));
    attr.prog_type = prog_type;
    attr.insns     = (uint64_t)(unsigned long)insns;
    attr.insn_cnt  = insn_cnt;
    attr.license   = (uint64_t)(unsigned long)(license ? license : "GPL");

    if (vlog && vlog->level > 0 && vlog->buf) {
        verifier_log_reset(vlog);
        attr.log_buf   = (uint64_t)(unsigned long)vlog->buf;
        attr.log_size  = vlog->size;
        attr.log_level = vlog->level;
    }

    res.fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
    if (res.fd >= 0) {
        res.accepted = 1;
    } else {
        res.err = errno;
    }

    return res;
}

/* ── PROG_TEST_RUN ───────────────────────────────────────────────── */

struct prog_test_run_result {
    int      err;         /* 0 on success, errno on failure */
    uint32_t retval;      /* program return value */
    uint32_t duration_ns; /* execution duration */
};

static inline struct prog_test_run_result
bpf_prog_test_run(int prog_fd,
                  const void *data_in, uint32_t data_in_size,
                  void *data_out, uint32_t *data_out_size,
                  uint32_t repeat)
{
    struct prog_test_run_result res = { 0 };
    union bpf_attr attr;

    memset(&attr, 0, sizeof(attr));
    attr.test.prog_fd     = prog_fd;
    attr.test.repeat      = repeat > 0 ? repeat : 1;

    if (data_in && data_in_size > 0) {
        attr.test.data_in     = (uint64_t)(unsigned long)data_in;
        attr.test.data_size_in = data_in_size;
    }
    if (data_out && data_out_size && *data_out_size > 0) {
        attr.test.data_out     = (uint64_t)(unsigned long)data_out;
        attr.test.data_size_out = *data_out_size;
    }

    int ret = sys_bpf(BPF_PROG_TEST_RUN, &attr, sizeof(attr));
    if (ret < 0) {
        res.err = errno;
    } else {
        res.retval      = attr.test.retval;
        res.duration_ns = attr.test.duration;
        if (data_out_size)
            *data_out_size = attr.test.data_size_out;
    }

    return res;
}

/* ── PROG_TEST_RUN (simple, no data) ─────────────────────────────── */

static inline struct prog_test_run_result
bpf_prog_test_run_simple(int prog_fd)
{
    return bpf_prog_test_run(prog_fd, NULL, 0, NULL, NULL, 1);
}

/* ── Convenience: create ARRAY map for oracle value storage ──────── */

/*
 * Create an ARRAY map with uint64_t values, used to store register
 * snapshots written by the BPF program during execution.
 * Each entry stores one 64-bit register value.
 */
static inline int bpf_create_oracle_map(uint32_t num_entries)
{
    return bpf_map_create(BPF_MAP_TYPE_ARRAY,
                          sizeof(uint32_t),   /* key: index */
                          sizeof(uint64_t),   /* value: register snapshot */
                          num_entries);
}

/* ── Close helper ────────────────────────────────────────────────── */

static inline void bpf_close_fd(int fd)
{
    if (fd >= 0)
        close(fd);
}

#endif /* BPF_SYSCALL_H */
