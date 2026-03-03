/*
 * verifier_log.h — Parse eBPF verifier verbose log output
 *
 * Extracts per-instruction register state declarations:
 *   - smin/smax, umin/umax (64-bit signed/unsigned bounds)
 *   - s32_min/s32_max, u32_min/u32_max (32-bit bounds)
 *   - tnum (mask, value)
 *   - register type (SCALAR_VALUE, PTR_TO_*, NOT_INIT)
 *
 * Also extracts:
 *   - Accepted/rejected status + rejection reason
 *   - states_processed / peak_states counts
 */

#ifndef VERIFIER_LOG_H
#define VERIFIER_LOG_H

#include <stdint.h>
#include <stdbool.h>

/* ── Register type enum ──────────────────────────────────────────── */

enum reg_type {
    REG_NOT_INIT = 0,
    REG_SCALAR_VALUE,
    REG_PTR_TO_CTX,
    REG_PTR_TO_MAP_VALUE,
    REG_PTR_TO_MAP_VALUE_OR_NULL,
    REG_PTR_TO_STACK,
    REG_PTR_TO_PACKET,
    REG_PTR_TO_PACKET_END,
    REG_PTR_TO_FLOW_KEYS,
    REG_PTR_TO_SOCKET,
    REG_PTR_TO_BTF_ID,
    REG_OTHER,
};

/* ── Per-register state (as declared by verifier) ────────────────── */

struct reg_state {
    enum reg_type type;

    /* 64-bit bounds */
    int64_t  smin_value;
    int64_t  smax_value;
    uint64_t umin_value;
    uint64_t umax_value;

    /* 32-bit sub-register bounds */
    int32_t  s32_min_value;
    int32_t  s32_max_value;
    uint32_t u32_min_value;
    uint32_t u32_max_value;

    /* tnum: value & ~mask are known bits; mask bits are unknown */
    uint64_t tnum_value;
    uint64_t tnum_mask;

    /* Precise tracking flag */
    bool     precise;

    /* Whether this register was mentioned in the log at this point */
    bool     present;

    /* Whether 32-bit bounds were explicitly parsed from the log.
     * When false, 32-bit fields are at default (full range) and
     * cross-domain WF checks involving them should be skipped. */
    bool     explicit_32bit;

    /* Per-field tracking: which 32-bit fields were explicitly parsed.
     * Kernel 5.x conditionally omits 32-bit fields when they match
     * 64-bit values or defaults. We need per-field tracking so
     * unparsed fields can still be inferred from 64-bit values. */
    bool     parsed_s32_min;
    bool     parsed_s32_max;
    bool     parsed_u32_min;
    bool     parsed_u32_max;
};

/* ── Per-instruction verifier state snapshot ──────────────────────── */

#define MAX_BPF_REGS 11

struct insn_state {
    int              insn_idx;
    struct reg_state regs[MAX_BPF_REGS];
    bool             valid;   /* was this insn_idx found in the log? */
};

/* ── Parsed log result ───────────────────────────────────────────── */

#define MAX_TRACKED_INSNS 4096

struct parsed_verifier_log {
    /* Per-instruction states */
    struct insn_state insns[MAX_TRACKED_INSNS];
    int               num_insns;

    /* Overall result */
    bool   accepted;
    char   reject_reason[256];

    /* Statistics from the summary line */
    int    insns_processed;
    int    total_states;
    int    peak_states;
    int    max_states_per_insn;
};

/* ── API ─────────────────────────────────────────────────────────── */

/*
 * Parse a verifier verbose log (level 2) into structured form.
 * Returns 0 on success, -1 on parse error.
 */
int parse_verifier_log(const char *log_buf, struct parsed_verifier_log *out);

/*
 * Check if a concrete register value falls within the verifier's
 * declared bounds for a given instruction index and register number.
 *
 * Returns:
 *   0  — value is within declared bounds (no violation)
 *   1  — value violates declared bounds (potential soundness bug!)
 *  -1  — no state found for this insn/reg
 */
int check_reg_bounds(const struct parsed_verifier_log *plog,
                     int insn_idx, int reg_num,
                     uint64_t actual_value);

/* ── Detailed bounds check with per-domain results ───────────────── */

/* Bitmask of which domains were violated */
#define DOMAIN_U64    (1 << 0)   /* unsigned 64-bit range */
#define DOMAIN_S64    (1 << 1)   /* signed 64-bit range */
#define DOMAIN_U32    (1 << 2)   /* unsigned 32-bit range */
#define DOMAIN_S32    (1 << 3)   /* signed 32-bit range */
#define DOMAIN_TNUM   (1 << 4)   /* tnum known bits */

/*
 * Like check_reg_bounds but returns a bitmask of which specific
 * domains the actual value violates (0 = all OK, -1 = no state found).
 */
int check_reg_bounds_detailed(const struct parsed_verifier_log *plog,
                              int insn_idx, int reg_num,
                              uint64_t actual_value);

/* ── Well-formedness checks (verifier internal consistency) ──────── */

/* Bitmask of well-formedness violations */
#define WF_TNUM_OVERLAP    (1 << 0)  /* (value & mask) != 0 */
#define WF_U64_ORDER       (1 << 1)  /* umin > umax */
#define WF_S64_ORDER       (1 << 2)  /* smin > smax */
#define WF_U32_ORDER       (1 << 3)  /* u32_min > u32_max */
#define WF_S32_ORDER       (1 << 4)  /* s32_min > s32_max */
#define WF_TNUM_UMIN       (1 << 5)  /* umin < tnum_value (impossible) */
#define WF_TNUM_UMAX       (1 << 6)  /* umax > tnum_value|tnum_mask */
#define WF_TNUM_U32MIN     (1 << 7)  /* u32_min < lower32(tnum_value) */
#define WF_TNUM_U32MAX     (1 << 8)  /* u32_max > lower32(tnum_value|tnum_mask) */
#define WF_CROSS_SIGN_U64  (1 << 9)  /* signed/unsigned 64-bit inconsistency */
#define WF_CROSS_SIGN_U32  (1 << 10) /* signed/unsigned 32-bit inconsistency */

/*
 * Check the internal consistency of a verifier register state.
 * Returns 0 if well-formed, or a bitmask of WF_* flags for violations.
 *
 * These checks detect verifier internal bugs where the abstract state
 * itself is malformed — regardless of any concrete value.
 *
 * Reference: tnum paper (CGO'22) §3, kernel reg_bounds_sync().
 */
int check_reg_wellformedness(const struct reg_state *rs);

/*
 * Print a human-readable summary of a register state.
 */
void print_reg_state(const struct reg_state *rs, int reg_num);

/*
 * Print a summary of the parsed log.
 */
void print_parsed_log_summary(const struct parsed_verifier_log *plog);

#endif /* VERIFIER_LOG_H */
