/*
 * kcov.h — KCOV kernel coverage tracing wrapper
 *
 * Reference: https://docs.kernel.org/dev-tools/kcov.html
 *
 * Wraps the /sys/kernel/debug/kcov device for per-thread PC trace collection.
 * When KCOV is unavailable (e.g., WSL2), kcov_open() returns -1 and all
 * other operations become no-ops — allowing the fuzzer to run in fallback mode.
 */

#ifndef KCOV_H
#define KCOV_H

#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

/* ── KCOV ioctl definitions (from linux/kcov.h) ─────────────────── */

#ifndef KCOV_INIT_TRACE
#define KCOV_INIT_TRACE  _IOR('c', 1, unsigned long)
#endif
#ifndef KCOV_ENABLE
#define KCOV_ENABLE      _IO('c', 100)
#endif
#ifndef KCOV_DISABLE
#define KCOV_DISABLE     _IO('c', 101)
#endif

/* Trace mode: collect PC addresses */
#ifndef KCOV_TRACE_PC
#define KCOV_TRACE_PC    0
#endif

/* ── Handle ──────────────────────────────────────────────────────── */

struct kcov_handle {
    int       fd;        /* /sys/kernel/debug/kcov fd, or -1 */
    uint64_t *buf;       /* mmap'd shared buffer */
    uint64_t  buf_size;  /* number of uint64_t entries (including counter) */
};

/* ── Open / Close ────────────────────────────────────────────────── */

/*
 * Open KCOV device and initialize for tracing.
 * buf_entries: max number of PCs to record (e.g., 64*1024).
 * Returns 0 on success, -1 if KCOV is unavailable.
 */
static inline int kcov_open(struct kcov_handle *kc, uint64_t buf_entries)
{
    kc->fd = -1;
    kc->buf = NULL;
    kc->buf_size = 0;

    int fd = open("/sys/kernel/debug/kcov", O_RDWR);
    if (fd < 0)
        return -1;

    if (ioctl(fd, KCOV_INIT_TRACE, buf_entries) != 0) {
        close(fd);
        return -1;
    }

    uint64_t mmap_size = buf_entries * sizeof(uint64_t);
    void *buf = mmap(NULL, mmap_size, PROT_READ | PROT_WRITE,
                     MAP_SHARED, fd, 0);
    if (buf == MAP_FAILED) {
        close(fd);
        return -1;
    }

    kc->fd = fd;
    kc->buf = (uint64_t *)buf;
    kc->buf_size = buf_entries;
    return 0;
}

static inline void kcov_close(struct kcov_handle *kc)
{
    if (kc->buf && kc->buf != MAP_FAILED) {
        munmap(kc->buf, kc->buf_size * sizeof(uint64_t));
        kc->buf = NULL;
    }
    if (kc->fd >= 0) {
        close(kc->fd);
        kc->fd = -1;
    }
}

/* ── Enable / Disable / Reset ────────────────────────────────────── */

static inline void kcov_enable(struct kcov_handle *kc)
{
    if (kc->fd >= 0)
        ioctl(kc->fd, KCOV_ENABLE, KCOV_TRACE_PC);
}

static inline void kcov_disable(struct kcov_handle *kc)
{
    if (kc->fd >= 0)
        ioctl(kc->fd, KCOV_DISABLE, 0);
}

static inline void kcov_reset(struct kcov_handle *kc)
{
    if (kc->buf)
        __atomic_store_n(&kc->buf[0], 0, __ATOMIC_RELAXED);
}

/* ── Read coverage data ──────────────────────────────────────────── */

/* Number of PCs collected since last reset/enable */
static inline uint64_t kcov_count(const struct kcov_handle *kc)
{
    if (!kc->buf)
        return 0;
    return __atomic_load_n(&kc->buf[0], __ATOMIC_RELAXED);
}

/* Get the i-th PC (0-indexed) */
static inline uint64_t kcov_pc(const struct kcov_handle *kc, uint64_t i)
{
    if (!kc->buf || i + 1 >= kc->buf_size)
        return 0;
    return kc->buf[i + 1];
}

/* Check if KCOV is available */
static inline int kcov_available(const struct kcov_handle *kc)
{
    return kc->fd >= 0;
}

#endif /* KCOV_H */
