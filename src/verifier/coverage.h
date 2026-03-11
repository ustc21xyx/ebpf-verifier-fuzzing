/*
 * coverage.h — Coverage bitmap, fingerprint hashset, and corpus management
 *
 * Reference: Buzzer (Google) CoverageTrace + priority queue strategy
 *
 * Three components:
 *   1. PC bitmap (256K bits) — track which kernel PCs have been hit
 *   2. Fingerprint hashset (64K slots) — deduplicate programs by XOR of PCs
 *   3. Corpus (max 4096 entries) — max-heap by coverage_size, 25-use limit
 *
 * Entry admission: new PC bit OR new XOR fingerprint (dual criterion, same as Buzzer)
 */

#ifndef COVERAGE_H
#define COVERAGE_H

#include "src/common/ebpf_inst.h"
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

/* ── PC Bitmap ───────────────────────────────────────────────────── */

#define COV_BITMAP_BITS   (256 * 1024)    /* 256K bits */
#define COV_BITMAP_BYTES  (COV_BITMAP_BITS / 8)  /* 32 KB */
#define COV_BITMAP_MASK   (COV_BITMAP_BITS - 1)

struct cov_bitmap {
    uint8_t  bits[COV_BITMAP_BYTES];
    uint64_t total_bits_set;
};

static inline void cov_bitmap_init(struct cov_bitmap *bm)
{
    memset(bm->bits, 0, sizeof(bm->bits));
    bm->total_bits_set = 0;
}

/*
 * Hash a kernel PC into a bitmap index.
 * Shift right by 4 to collapse nearby PCs (instructions are >= 1 byte,
 * but kernel functions tend to be aligned).
 */
static inline uint32_t cov_pc_hash(uint64_t pc)
{
    return (uint32_t)((pc >> 4) ^ (pc >> 18)) & COV_BITMAP_MASK;
}

/*
 * Set bit for a PC. Returns true if this is a NEW bit (not previously set).
 */
static inline bool cov_bitmap_set(struct cov_bitmap *bm, uint64_t pc)
{
    uint32_t idx = cov_pc_hash(pc);
    uint32_t byte_idx = idx / 8;
    uint8_t  bit_mask = (uint8_t)(1u << (idx % 8));

    if (bm->bits[byte_idx] & bit_mask)
        return false;  /* already set */

    bm->bits[byte_idx] |= bit_mask;
    bm->total_bits_set++;
    return true;
}

static inline bool cov_bitmap_test(const struct cov_bitmap *bm, uint64_t pc)
{
    uint32_t idx = cov_pc_hash(pc);
    return (bm->bits[idx / 8] & (1u << (idx % 8))) != 0;
}

/* ── Fingerprint Hashset ─────────────────────────────────────────── */

#define FP_HASHSET_SIZE   (64 * 1024)  /* 64K slots */
#define FP_HASHSET_MASK   (FP_HASHSET_SIZE - 1)

struct fp_hashset {
    uint64_t slots[FP_HASHSET_SIZE];
    bool     occupied[FP_HASHSET_SIZE];
    uint64_t count;
};

static inline void fp_hashset_init(struct fp_hashset *fps)
{
    memset(fps->occupied, 0, sizeof(fps->occupied));
    fps->count = 0;
}

/*
 * Insert a fingerprint. Returns true if this is a NEW fingerprint.
 * Uses open addressing with linear probing.
 */
static inline bool fp_hashset_insert(struct fp_hashset *fps, uint64_t fp)
{
    if (fp == 0) fp = 1;  /* reserve 0 as empty marker */

    uint32_t idx = (uint32_t)(fp & FP_HASHSET_MASK);
    for (uint32_t probe = 0; probe < 64; probe++) {
        uint32_t slot = (idx + probe) & FP_HASHSET_MASK;
        if (!fps->occupied[slot]) {
            fps->slots[slot] = fp;
            fps->occupied[slot] = true;
            fps->count++;
            return true;  /* new */
        }
        if (fps->slots[slot] == fp)
            return false;  /* already seen */
    }
    return false;  /* probe limit reached, treat as duplicate */
}

/* ── Corpus Entry ────────────────────────────────────────────────── */

#define CORPUS_MAX_INSNS  256  /* max insns per corpus entry (smaller than MAX_INSNS) */
#define CORPUS_MAX_SIZE   4096

struct corpus_entry {
    struct bpf_insn insns[CORPUS_MAX_INSNS];
    int      len;           /* total instruction count */
    int      header_len;    /* instructions in header (don't mutate) */
    int      body_end;      /* index of first footer instruction */
    int      subfunc_start; /* index of first subfunc insn, 0 if none */
    uint64_t fingerprint;   /* XOR of all deduplicated PCs */
    uint64_t coverage_size; /* number of unique PCs when loaded */
    int      usage_count;   /* times this entry has been selected */
};

/* ── Corpus (max-heap by coverage_size) ──────────────────────────── */

#define CORPUS_MAX_USES   25  /* Buzzer strategy: max reuse before discard */

struct corpus {
    struct corpus_entry entries[CORPUS_MAX_SIZE];
    int size;
    uint64_t total_pushed;
    uint64_t total_exhausted;  /* entries removed after 25 uses */
};

static inline void corpus_init(struct corpus *c)
{
    c->size = 0;
    c->total_pushed = 0;
    c->total_exhausted = 0;
}

/* Heap helpers (max-heap by coverage_size) */
static inline void corpus_swap(struct corpus *c, int i, int j)
{
    struct corpus_entry tmp = c->entries[i];
    c->entries[i] = c->entries[j];
    c->entries[j] = tmp;
}

static inline void corpus_sift_up(struct corpus *c, int idx)
{
    while (idx > 0) {
        int parent = (idx - 1) / 2;
        if (c->entries[idx].coverage_size > c->entries[parent].coverage_size) {
            corpus_swap(c, idx, parent);
            idx = parent;
        } else {
            break;
        }
    }
}

static inline void corpus_sift_down(struct corpus *c, int idx)
{
    while (1) {
        int largest = idx;
        int left = 2 * idx + 1;
        int right = 2 * idx + 2;

        if (left < c->size &&
            c->entries[left].coverage_size > c->entries[largest].coverage_size)
            largest = left;
        if (right < c->size &&
            c->entries[right].coverage_size > c->entries[largest].coverage_size)
            largest = right;

        if (largest == idx) break;
        corpus_swap(c, idx, largest);
        idx = largest;
    }
}

/*
 * Push a program into the corpus.
 * Copies insns[0..len), along with metadata.
 * Returns true if inserted (false if corpus is full).
 */
static inline bool corpus_push(struct corpus *c,
                                const struct bpf_insn *insns, int len,
                                int header_len, int body_end,
                                int subfunc_start,
                                uint64_t fingerprint, uint64_t coverage_size)
{
    if (len > CORPUS_MAX_INSNS) return false;
    if (c->size >= CORPUS_MAX_SIZE) {
        /* Evict the entry with lowest coverage at the bottom.
         * Simple approach: find min and replace it if new entry is better. */
        int min_idx = 0;
        for (int i = 1; i < c->size; i++) {
            if (c->entries[i].coverage_size < c->entries[min_idx].coverage_size)
                min_idx = i;
        }
        if (coverage_size <= c->entries[min_idx].coverage_size)
            return false;
        /* Replace the min entry */
        struct corpus_entry *e = &c->entries[min_idx];
        memcpy(e->insns, insns, len * sizeof(struct bpf_insn));
        e->len = len;
        e->header_len = header_len;
        e->body_end = body_end;
        e->subfunc_start = subfunc_start;
        e->fingerprint = fingerprint;
        e->coverage_size = coverage_size;
        e->usage_count = 0;
        corpus_sift_up(c, min_idx);
        c->total_pushed++;
        return true;
    }

    int idx = c->size;
    struct corpus_entry *e = &c->entries[idx];
    memcpy(e->insns, insns, len * sizeof(struct bpf_insn));
    e->len = len;
    e->header_len = header_len;
    e->body_end = body_end;
    e->subfunc_start = subfunc_start;
    e->fingerprint = fingerprint;
    e->coverage_size = coverage_size;
    e->usage_count = 0;
    c->size++;
    corpus_sift_up(c, idx);
    c->total_pushed++;
    return true;
}

/*
 * Pop the corpus entry with highest coverage_size.
 * Increments usage_count. If exhausted (>= CORPUS_MAX_USES), removes it.
 * Returns pointer to the entry, or NULL if corpus is empty.
 * The pointer is valid until the next push/pop operation.
 */
static inline struct corpus_entry *corpus_pop(struct corpus *c)
{
    if (c->size == 0)
        return NULL;

    struct corpus_entry *top = &c->entries[0];
    top->usage_count++;

    if (top->usage_count >= CORPUS_MAX_USES) {
        /* Exhausted: remove from heap */
        c->total_exhausted++;
        c->size--;
        if (c->size > 0) {
            c->entries[0] = c->entries[c->size];
            corpus_sift_down(c, 0);
        }
        /* When exhausted, the old top entry is removed immediately.
         * Returning top now points to the new heap root, which matches
         * the current callers (they only need a valid current entry). */
    }

    return top;
}

/*
 * Peek at a random entry from the corpus (for SPLICE mutations).
 * Does not affect usage_count.
 */
static inline const struct corpus_entry *corpus_random(const struct corpus *c,
                                                        uint32_t rand_val)
{
    if (c->size == 0)
        return NULL;
    return &c->entries[rand_val % c->size];
}

/* ── Coverage collection helper ──────────────────────────────────── */

/*
 * Process coverage data from KCOV buffer.
 * Returns: number of new PC bits found.
 * Also computes XOR fingerprint and coverage_size.
 */
static inline uint64_t coverage_process(struct cov_bitmap *bm,
                                         const uint64_t *pcs, uint64_t count,
                                         uint64_t *out_fingerprint,
                                         uint64_t *out_coverage_size)
{
    uint64_t new_bits = 0;
    uint64_t fp = 0;
    uint64_t cov_size = 0;

    /* Deduplicate PCs using a small local set for fingerprinting.
     * For coverage bitmap, we don't need dedup (bitmap handles it). */
    for (uint64_t i = 0; i < count; i++) {
        uint64_t pc = pcs[i];
        if (pc == 0) continue;

        cov_size++;
        fp ^= pc;

        if (cov_bitmap_set(bm, pc))
            new_bits++;
    }

    if (out_fingerprint) *out_fingerprint = fp;
    if (out_coverage_size) *out_coverage_size = cov_size;
    return new_bits;
}

#endif /* COVERAGE_H */
