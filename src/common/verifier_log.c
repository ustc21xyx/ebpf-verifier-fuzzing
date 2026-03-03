/*
 * verifier_log.c — Parse eBPF verifier verbose log output
 *
 * The verifier log (level 2) has this general format:
 *
 *   func#0 @0
 *   0: R1=ctx(off=0,imm=0) R10=fp0
 *   0: (b7) r0 = 0                  ; R0_w=0
 *   1: (b4) w1 = 5                  ; R1_w=0x5
 *   ...
 *   processed N insns ...
 *
 * Register annotations appear after ';' and look like:
 *   R0_w=0                              — exact scalar value
 *   R0_w=scalar(id=0,umax=255)          — bounded scalar
 *   R0=scalar(smin=0,smax=100,umin=0,umax=100,var_off=(0x0; 0x7f))
 *   R1=ctx(off=0,imm=0)                 — context pointer
 *   R0=map_value(off=0,ks=4,vs=8,imm=0) — map value pointer
 *
 * We parse the annotation side (after ';') to extract register bounds.
 */

#include "verifier_log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <limits.h>
#include <inttypes.h>

/* ── Helpers ─────────────────────────────────────────────────────── */

static void init_reg_state(struct reg_state *rs)
{
    memset(rs, 0, sizeof(*rs));
    rs->type = REG_NOT_INIT;
    rs->smin_value = INT64_MIN;
    rs->smax_value = INT64_MAX;
    rs->umin_value = 0;
    rs->umax_value = UINT64_MAX;
    rs->s32_min_value = INT32_MIN;
    rs->s32_max_value = INT32_MAX;
    rs->u32_min_value = 0;
    rs->u32_max_value = UINT32_MAX;
    rs->tnum_value = 0;
    rs->tnum_mask = UINT64_MAX;
    rs->present = false;
    rs->precise = false;
    /* Per-field parsed flags already zeroed by memset */
}

static void init_insn_state(struct insn_state *is)
{
    is->insn_idx = -1;
    is->valid = false;
    for (int i = 0; i < MAX_BPF_REGS; i++)
        init_reg_state(&is->regs[i]);
}

/* Skip whitespace */
static const char *skip_ws(const char *p)
{
    while (*p && isspace((unsigned char)*p))
        p++;
    return p;
}

/*
 * Find the annotation-separator ';' that is NOT inside parentheses.
 *
 * In 6.x logs:  "0: (b7) r0 = 0  ; R0_w=scalar(...)"
 *   → the ';' between instruction and annotations is at depth 0
 *
 * In 5.x logs:  "3: R6_w=inv(...,var_off=(0x0; 0x1ff)) R10=fp0"
 *   → the only ';' is inside var_off=(...) at depth >= 1
 *   → returns NULL, so the else-branch (state line) handles it
 */
static const char *find_annotation_semi(const char *start, const char *end)
{
    int depth = 0;
    for (const char *p = start; p < end; p++) {
        if (*p == '(') depth++;
        else if (*p == ')') { if (depth > 0) depth--; }
        else if (*p == ';' && depth == 0) return p;
    }
    return NULL;
}

/* Parse a decimal or hex integer, advancing *pp */
static int64_t parse_int(const char **pp)
{
    const char *p = *pp;
    int neg = 0;

    if (*p == '-') {
        neg = 1;
        p++;
    }

    uint64_t val = 0;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        while (isxdigit((unsigned char)*p)) {
            val = val * 16;
            if (*p >= '0' && *p <= '9')
                val += *p - '0';
            else if (*p >= 'a' && *p <= 'f')
                val += *p - 'a' + 10;
            else
                val += *p - 'A' + 10;
            p++;
        }
    } else {
        while (isdigit((unsigned char)*p)) {
            val = val * 10 + (*p - '0');
            p++;
        }
    }

    *pp = p;
    return neg ? -(int64_t)val : (int64_t)val;
}

/* Parse uint64 (always non-negative, for tnum) */
static uint64_t parse_uint64(const char **pp)
{
    const char *p = *pp;
    uint64_t val = 0;

    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        while (isxdigit((unsigned char)*p)) {
            val = val * 16;
            if (*p >= '0' && *p <= '9')
                val += *p - '0';
            else if (*p >= 'a' && *p <= 'f')
                val += *p - 'a' + 10;
            else
                val += *p - 'A' + 10;
            p++;
        }
    } else {
        while (isdigit((unsigned char)*p)) {
            val = val * 10 + (*p - '0');
            p++;
        }
    }

    *pp = p;
    return val;
}

/* ── Parse scalar(...) annotation ────────────────────────────────── */

/*
 * Parse the inside of scalar(...)
 * Examples:
 *   scalar(id=0,umax=255)
 *   scalar(smin=0,smax=100,umin=0,umax=100,var_off=(0x0; 0x7f))
 *   scalar(id=0,smin=-128,smax=127,umin=0,umax=255,
 *          s32_min=-128,s32_max=127,u32_min=0,u32_max=255,
 *          var_off=(0x0; 0xff))
 */
static void parse_scalar_fields(const char *start, const char *end,
                                struct reg_state *rs)
{
    const char *p = start;

    while (p < end) {
        p = skip_ws(p);
        if (p >= end) break;

        /* Find field name */
        const char *name_start = p;
        while (p < end && *p != '=' && *p != ',' && *p != ')')
            p++;
        if (p >= end || *p != '=') break;

        int name_len = (int)(p - name_start);
        p++; /* skip '=' */

        /* var_off=(value; mask) */
        if (name_len == 7 && strncmp(name_start, "var_off", 7) == 0) {
            if (*p == '(') p++;
            rs->tnum_value = parse_uint64(&p);
            /* skip '; ' */
            while (p < end && (*p == ';' || *p == ' '))
                p++;
            rs->tnum_mask = parse_uint64(&p);
            if (*p == ')') p++;
        }
        /* Signed 64-bit bounds */
        else if (name_len == 4 && strncmp(name_start, "smin", 4) == 0) {
            rs->smin_value = parse_int(&p);
        }
        else if (name_len == 4 && strncmp(name_start, "smax", 4) == 0) {
            rs->smax_value = parse_int(&p);
        }
        /* Unsigned 64-bit bounds */
        else if (name_len == 4 && strncmp(name_start, "umin", 4) == 0) {
            rs->umin_value = (uint64_t)parse_int(&p);
        }
        else if (name_len == 4 && strncmp(name_start, "umax", 4) == 0) {
            rs->umax_value = (uint64_t)parse_int(&p);
        }
        /* Signed 32-bit bounds */
        else if (name_len == 8 && strncmp(name_start, "s32_min", 7) == 0) {
            rs->s32_min_value = (int32_t)parse_int(&p);
            rs->explicit_32bit = true;
            rs->parsed_s32_min = true;
        }
        else if (name_len == 8 && strncmp(name_start, "s32_max", 7) == 0) {
            rs->s32_max_value = (int32_t)parse_int(&p);
            rs->explicit_32bit = true;
            rs->parsed_s32_max = true;
        }
        /* Unsigned 32-bit bounds */
        else if (name_len == 8 && strncmp(name_start, "u32_min", 7) == 0) {
            rs->u32_min_value = (uint32_t)parse_int(&p);
            rs->explicit_32bit = true;
            rs->parsed_u32_min = true;
        }
        else if (name_len == 8 && strncmp(name_start, "u32_max", 7) == 0) {
            rs->u32_max_value = (uint32_t)parse_int(&p);
            rs->explicit_32bit = true;
            rs->parsed_u32_max = true;
        }
        /* Old kernel (5.x) field names with _value suffix */
        else if (name_len == 10 && strncmp(name_start, "smin_value", 10) == 0) {
            rs->smin_value = parse_int(&p);
        }
        else if (name_len == 10 && strncmp(name_start, "smax_value", 10) == 0) {
            rs->smax_value = parse_int(&p);
        }
        else if (name_len == 10 && strncmp(name_start, "umin_value", 10) == 0) {
            rs->umin_value = (uint64_t)parse_int(&p);
        }
        else if (name_len == 10 && strncmp(name_start, "umax_value", 10) == 0) {
            rs->umax_value = (uint64_t)parse_int(&p);
        }
        else if (name_len == 13 && strncmp(name_start, "s32_min_value", 13) == 0) {
            rs->s32_min_value = (int32_t)parse_int(&p);
            rs->explicit_32bit = true;
            rs->parsed_s32_min = true;
        }
        else if (name_len == 13 && strncmp(name_start, "s32_max_value", 13) == 0) {
            rs->s32_max_value = (int32_t)parse_int(&p);
            rs->explicit_32bit = true;
            rs->parsed_s32_max = true;
        }
        else if (name_len == 13 && strncmp(name_start, "u32_min_value", 13) == 0) {
            rs->u32_min_value = (uint32_t)parse_int(&p);
            rs->explicit_32bit = true;
            rs->parsed_u32_min = true;
        }
        else if (name_len == 13 && strncmp(name_start, "u32_max_value", 13) == 0) {
            rs->u32_max_value = (uint32_t)parse_int(&p);
            rs->explicit_32bit = true;
            rs->parsed_u32_max = true;
        }
        /* id, ref_obj_id, off, imm, etc. — skip */
        else {
            /* Skip unknown field value */
            while (p < end && *p != ',' && *p != ')')
                p++;
        }

        /* Skip comma separator */
        if (p < end && *p == ',')
            p++;
    }
}

/* ── Parse a single register annotation ──────────────────────────── */

/*
 * Parse one "Rn=..." or "Rn_w=..." token.
 * The _w suffix indicates the register was written at this insn.
 *
 * Formats:
 *   R0=0                   — exact known value (shorthand for scalar)
 *   R0_w=0x5               — exact known value, written here
 *   R0=scalar(...)         — bounded scalar
 *   R0=invP0               — invariant, skip
 *   R1=ctx(off=0,imm=0)    — context pointer
 *   R0=map_value(...)      — map value pointer
 *   R0=map_value_or_null(...) — nullable map pointer
 *   R10=fp0                — frame pointer
 */
static int parse_one_reg(const char **pp, struct insn_state *is)
{
    const char *p = *pp;

    /* Expect 'R' followed by digit */
    if (*p != 'R') return -1;
    p++;

    int reg_num = 0;
    while (isdigit((unsigned char)*p)) {
        reg_num = reg_num * 10 + (*p - '0');
        p++;
    }
    if (reg_num >= MAX_BPF_REGS) {
        *pp = p;
        return -1;
    }

    /* Skip optional liveness suffix (_w, _r, _rw, _D, _wD, etc.)
     * In kernel 5.x, print_liveness() prints '_' then any combo of r/w/D */
    if (*p == '_') {
        const char *q = p + 1;
        while (*q == 'r' || *q == 'w' || *q == 'D')
            q++;
        if (q > p + 1)  /* at least one flag char after '_' */
            p = q;
    }

    /* Expect '=' */
    if (*p != '=') {
        *pp = p;
        return -1;
    }
    p++;

    struct reg_state *rs = &is->regs[reg_num];
    init_reg_state(rs);
    rs->present = true;

    /* Determine type by looking at what follows '=' */

    if (strncmp(p, "scalar(", 7) == 0) {
        rs->type = REG_SCALAR_VALUE;
        p += 7;
        /* Find matching ')' */
        const char *end = p;
        int depth = 1;
        while (*end && depth > 0) {
            if (*end == '(') depth++;
            else if (*end == ')') depth--;
            end++;
        }
        parse_scalar_fields(p, end - 1, rs);
        p = end;
    }
    else if (strncmp(p, "ctx(", 4) == 0 || strncmp(p, "ctx", 3) == 0) {
        rs->type = REG_PTR_TO_CTX;
        /* skip until space or end */
        while (*p && !isspace((unsigned char)*p) && *p != 'R')
            p++;
    }
    else if (strncmp(p, "map_value_or_null(", 18) == 0 ||
             strncmp(p, "map_value_or_null", 17) == 0) {
        rs->type = REG_PTR_TO_MAP_VALUE_OR_NULL;
        while (*p && !isspace((unsigned char)*p) && *p != 'R')
            p++;
    }
    else if (strncmp(p, "map_value(", 10) == 0 ||
             strncmp(p, "map_value", 9) == 0) {
        rs->type = REG_PTR_TO_MAP_VALUE;
        while (*p && !isspace((unsigned char)*p) && *p != 'R')
            p++;
    }
    else if (strncmp(p, "fp", 2) == 0) {
        rs->type = REG_PTR_TO_STACK;
        while (*p && !isspace((unsigned char)*p) && *p != 'R')
            p++;
    }
    else if (strncmp(p, "pkt(", 4) == 0 || strncmp(p, "pkt", 3) == 0) {
        rs->type = REG_PTR_TO_PACKET;
        while (*p && !isspace((unsigned char)*p) && *p != 'R')
            p++;
    }
    else if (strncmp(p, "pkt_end", 7) == 0) {
        rs->type = REG_PTR_TO_PACKET_END;
        while (*p && !isspace((unsigned char)*p) && *p != 'R')
            p++;
    }
    else if (*p == '-' || isdigit((unsigned char)*p)) {
        /* Exact numeric value — this is a known scalar */
        rs->type = REG_SCALAR_VALUE;
        int64_t val = parse_int(&p);
        rs->smin_value = val;
        rs->smax_value = val;
        rs->umin_value = (uint64_t)val;
        rs->umax_value = (uint64_t)val;
        rs->s32_min_value = (int32_t)val;
        rs->s32_max_value = (int32_t)val;
        rs->u32_min_value = (uint32_t)val;
        rs->u32_max_value = (uint32_t)val;
        rs->tnum_value = (uint64_t)val;
        rs->tnum_mask = 0;
        rs->explicit_32bit = true;  /* exact value implies known 32-bit */
    }
    else if (strncmp(p, "inv", 3) == 0) {
        /* Older kernel (<=5.x) format for SCALAR_VALUE.
         * Type string is "inv" (renamed to "scalar" in 6.x).
         *
         * Formats:
         *   inv256          — known constant 256
         *   invP256         — known constant 256 (precise)
         *   inv(id=0,...)   — bounded scalar with old field names
         *   invP(id=0,...)  — bounded scalar (precise)
         *
         * Old field names use _value suffix:
         *   smin_value, smax_value, umin_value, umax_value,
         *   s32_min_value, s32_max_value, u32_min_value, u32_max_value
         */
        rs->type = REG_SCALAR_VALUE;
        p += 3; /* skip "inv" */
        if (*p == 'P') {
            rs->precise = true;
            p++;
        }

        if (*p == '(') {
            /* inv(id=0,smin_value=X,...) — bounded scalar */
            p++; /* skip '(' */
            const char *end = p;
            int depth = 1;
            while (*end && depth > 0) {
                if (*end == '(') depth++;
                else if (*end == ')') depth--;
                end++;
            }
            parse_scalar_fields(p, end - 1, rs);
            p = end;

            /* Post-parse fixup for old format conditional printing:
             * 5.x omits smin_value when smin==umin or smin==S64_MIN.
             * If the unsigned range is entirely non-negative (umax fits
             * in signed positive), infer signed bounds from unsigned. */
            if (rs->umax_value <= (uint64_t)INT64_MAX) {
                if (rs->smin_value == INT64_MIN)
                    rs->smin_value = (int64_t)rs->umin_value;
                if (rs->smax_value == INT64_MAX)
                    rs->smax_value = (int64_t)rs->umax_value;
            }
            /* Infer 32-bit bounds from 64-bit for fields not explicitly
             * set in the log.
             *
             * Kernel 5.x conditionally omits 32-bit fields:
             *   u32_min: omitted when u32_min == umin OR u32_min == 0
             *   u32_max: omitted when u32_max == umax OR u32_max == UINT32_MAX
             *   s32_min: omitted when s32_min == smin OR s32_min == INT32_MIN
             *   s32_max: omitted when s32_max == smax OR s32_max == INT32_MAX
             *
             * When omitted and umax <= UINT32_MAX, the most likely value
             * for u32_min is (uint32_t)umin (since it was omitted because
             * u32_min == umin). Use per-field tracking to avoid overwriting
             * fields that were explicitly parsed.
             */
            if (rs->umax_value <= (uint64_t)UINT32_MAX) {
                /* Full 64-bit range fits in 32 bits → infer all u32/s32 */
                if (!rs->parsed_u32_min)
                    rs->u32_min_value = (uint32_t)rs->umin_value;
                if (!rs->parsed_u32_max)
                    rs->u32_max_value = (uint32_t)rs->umax_value;
                if (rs->smax_value <= (int64_t)INT32_MAX &&
                    rs->smin_value >= (int64_t)INT32_MIN) {
                    if (!rs->parsed_s32_min)
                        rs->s32_min_value = (int32_t)rs->smin_value;
                    if (!rs->parsed_s32_max)
                        rs->s32_max_value = (int32_t)rs->smax_value;
                }
                /* Mark as having inferred 32-bit bounds for WF checking */
                if (!rs->explicit_32bit &&
                    (rs->u32_min_value != 0 ||
                     rs->u32_max_value != UINT32_MAX))
                    rs->explicit_32bit = true;
            } else {
                /* umax > UINT32_MAX — 64-bit range doesn't fit in 32 bits.
                 * We can still infer some 32-bit fields from 64-bit values
                 * based on the kernel's conditional printing rules.
                 *
                 * u32_min: omitted when u32_min == umin OR u32_min == 0.
                 *   If umin <= UINT32_MAX, omission likely means u32_min == umin.
                 * u32_max: omitted when u32_max == umax OR u32_max == UINT32_MAX.
                 *   If umax > UINT32_MAX, u32_max != umax always. So omission
                 *   means u32_max == UINT32_MAX, which is our default.
                 * s32_min: omitted when s32_min == smin OR s32_min == INT32_MIN.
                 *   If smin fits in int32, omission means s32_min == smin.
                 * s32_max: omitted when s32_max == smax OR s32_max == INT32_MAX.
                 *   If smax fits in int32, omission means s32_max == smax.
                 */
                if (!rs->parsed_u32_min &&
                    rs->umin_value <= (uint64_t)UINT32_MAX)
                    rs->u32_min_value = (uint32_t)rs->umin_value;
                if (!rs->parsed_s32_min &&
                    rs->smin_value >= (int64_t)INT32_MIN &&
                    rs->smin_value <= (int64_t)INT32_MAX)
                    rs->s32_min_value = (int32_t)rs->smin_value;
                if (!rs->parsed_s32_max &&
                    rs->smax_value >= (int64_t)INT32_MIN &&
                    rs->smax_value <= (int64_t)INT32_MAX)
                    rs->s32_max_value = (int32_t)rs->smax_value;
            }
        }
        else if (*p == '-' || isdigit((unsigned char)*p)) {
            /* inv256 or invP-5 — known constant value */
            int64_t val = parse_int(&p);
            rs->smin_value = val;
            rs->smax_value = val;
            rs->umin_value = (uint64_t)val;
            rs->umax_value = (uint64_t)val;
            rs->s32_min_value = (int32_t)val;
            rs->s32_max_value = (int32_t)val;
            rs->u32_min_value = (uint32_t)val;
            rs->u32_max_value = (uint32_t)val;
            rs->tnum_value = (uint64_t)val;
            rs->tnum_mask = 0;
            rs->explicit_32bit = true;
        }
        else {
            /* Fallback: skip unknown inv format */
            while (*p && !isspace((unsigned char)*p) && *p != 'R')
                p++;
        }
    }
    else {
        /* Unknown type — skip */
        rs->type = REG_OTHER;
        while (*p && !isspace((unsigned char)*p) && *p != 'R')
            p++;
    }

    *pp = p;
    return 0;
}

/* ── Parse the summary line ──────────────────────────────────────── */

/*
 * Example:
 *   processed 2 insns (limit 1000000) max_states_per_insn 0
 *   total_states 0 peak_states 0 mark_read 0
 */
static void parse_summary_line(const char *line,
                               struct parsed_verifier_log *plog)
{
    const char *p;

    p = strstr(line, "processed ");
    if (p) {
        p += 10;
        plog->insns_processed = (int)parse_int(&p);
    }

    p = strstr(line, "max_states_per_insn ");
    if (p) {
        p += 19;
        plog->max_states_per_insn = (int)parse_int(&p);
    }

    p = strstr(line, "total_states ");
    if (p) {
        p += 13;
        plog->total_states = (int)parse_int(&p);
    }

    p = strstr(line, "peak_states ");
    if (p) {
        p += 12;
        plog->peak_states = (int)parse_int(&p);
    }
}

/* ── Find or create insn_state slot ──────────────────────────────── */

/*
 * Always create a NEW slot for each visit to an instruction.
 * The verifier may visit the same instruction on multiple execution paths,
 * each with different register states. We store all of them so the oracle
 * can check against the correct path.
 */
static struct insn_state *get_insn_slot(struct parsed_verifier_log *plog,
                                        int insn_idx)
{
    if (plog->num_insns >= MAX_TRACKED_INSNS)
        return NULL;

    struct insn_state *is = &plog->insns[plog->num_insns++];
    init_insn_state(is);
    is->insn_idx = insn_idx;
    is->valid = true;
    return is;
}

/* ── Main parser ─────────────────────────────────────────────────── */

int parse_verifier_log(const char *log_buf, struct parsed_verifier_log *out)
{
    if (!log_buf || !out)
        return -1;

    memset(out, 0, sizeof(*out));
    bool saw_summary = false;

    const char *line = log_buf;

    while (*line) {
        /* Find end of current line */
        const char *eol = strchr(line, '\n');
        if (!eol)
            eol = line + strlen(line);

        int line_len = (int)(eol - line);

        /* Check for rejection */
        if (strstr(line, "R0 !read_ok") ||
            strstr(line, "permission denied") ||
            strstr(line, "invalid access") ||
            strstr(line, "unreachable insn") ||
            strstr(line, "jump out of range") ||
            (line_len > 0 && line[0] == 'R' && strstr(line, "is not allowed"))) {
            /* Generic: look for lines without a numeric prefix that look like errors */
        }

        /* More reliable: check for common rejection patterns at end of log */
        const char *reject_marker = strstr(line, "-- END PROG LOAD LOG --");
        if (reject_marker) {
            /* If we reach here, earlier lines contain the reason */
        }

        /* Summary line */
        if (strncmp(line, "processed ", 10) == 0 ||
            strstr(line, "processed ") == line) {
            saw_summary = true;
            parse_summary_line(line, out);
            goto next_line;
        }

        /* Check for verification failure in this line */
        /* The verifier's rejection reason is usually the last line before
         * "processed N insns" or simply the last meaningful line. */
        /* We'll look for known rejection keywords */

        /* Instruction line: starts with "N: " where N is the insn index */
        {
            const char *p = skip_ws(line);
            if (isdigit((unsigned char)*p)) {
                int insn_idx = 0;
                while (isdigit((unsigned char)*p)) {
                    insn_idx = insn_idx * 10 + (*p - '0');
                    p++;
                }
                if (*p == ':') {
                    p++;

                    /* Look for register annotations after ';'
                     * Use paren-aware search so we don't match ';'
                     * inside var_off=(value; mask) on older kernels */
                    const char *semi = find_annotation_semi(p, eol);
                    if (semi) {
                        semi++; /* skip ';' */
                        semi = skip_ws(semi);

                        struct insn_state *is = get_insn_slot(out, insn_idx);
                        if (is) {
                            /* Parse all Rn=... tokens */
                            const char *rp = semi;
                            while (*rp && rp < eol) {
                                rp = skip_ws(rp);
                                if (*rp == 'R' && isdigit((unsigned char)*(rp+1))) {
                                    parse_one_reg(&rp, is);
                                } else {
                                    rp++;
                                }
                            }
                        }
                    }

                    /* Also check the beginning-of-insn state lines like:
                     * "0: R1=ctx(off=0,imm=0) R10=fp0"
                     * These don't have ';' but have register annotations
                     * directly after "N: " */
                    else {
                        p = skip_ws(p);
                        if (*p == 'R' && isdigit((unsigned char)*(p+1))) {
                            struct insn_state *is = get_insn_slot(out, insn_idx);
                            if (is) {
                                while (*p && p < eol) {
                                    p = skip_ws(p);
                                    if (*p == 'R' && isdigit((unsigned char)*(p+1))) {
                                        parse_one_reg(&p, is);
                                    } else {
                                        p++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

next_line:
        line = (*eol) ? eol + 1 : eol;
    }

    /* Determine accepted/rejected: if there's no "processed" line,
     * check if we got any states at all. If the log ends with an
     * error-like message, mark as rejected. */
    out->accepted = saw_summary;

    /* Simple heuristic: search for common rejection phrases in the whole log */
    if (strstr(log_buf, "invalid bpf_context access") ||
        strstr(log_buf, "R0 is not allowed") ||
        strstr(log_buf, "jump out of range") ||
        strstr(log_buf, "unreachable insn") ||
        strstr(log_buf, "invalid access to map value") ||
        strstr(log_buf, "math between") ||
        strstr(log_buf, "invalid mem access") ||
        strstr(log_buf, "back-edge from insn") ||
        strstr(log_buf, "program is too large") ||
        strstr(log_buf, "invalid indirect read") ||
        strstr(log_buf, "invalid stack") ||
        strstr(log_buf, "invalid read from stack") ||
        strstr(log_buf, "invalid write to stack") ||
        strstr(log_buf, "min value is negative") ||
        strstr(log_buf, "BPF program is too large") ||
        strstr(log_buf, "last insn is not an exit") ||
        strstr(log_buf, "not an exit or jmp")) {
        out->accepted = false;
        /* Try to extract the last error line as reject reason */
        const char *last_nl = NULL;
        const char *p = log_buf;
        const char *prev_line = log_buf;
        while (*p) {
            if (*p == '\n') {
                last_nl = p;
                if (*(p+1) && *(p+1) != '\n')
                    prev_line = p + 1;
            }
            p++;
        }
        if (prev_line) {
            const char *end = last_nl ? last_nl : p;
            int len = (int)(end - prev_line);
            if (len > 255) len = 255;
            memcpy(out->reject_reason, prev_line, len);
            out->reject_reason[len] = '\0';
        }
    }

    return 0;
}

/* ── Bounds checking (multi-path aware) ──────────────────────────── */

int check_reg_bounds(const struct parsed_verifier_log *plog,
                     int insn_idx, int reg_num,
                     uint64_t actual_value)
{
    int detail = check_reg_bounds_detailed(plog, insn_idx, reg_num,
                                           actual_value);
    if (detail < 0)
        return -1;
    return detail > 0 ? 1 : 0;
}

/* ── Check bounds for one register state (single path) ───────────── */

static int check_bounds_one(const struct reg_state *rs,
                            uint64_t actual_value)
{
    int violations = 0;

    if (actual_value < rs->umin_value || actual_value > rs->umax_value)
        violations |= DOMAIN_U64;

    int64_t sval = (int64_t)actual_value;
    if (sval < rs->smin_value || sval > rs->smax_value)
        violations |= DOMAIN_S64;

    uint32_t u32_val = (uint32_t)actual_value;
    if (u32_val < rs->u32_min_value || u32_val > rs->u32_max_value)
        violations |= DOMAIN_U32;

    int32_t s32_val = (int32_t)u32_val;
    if (s32_val < rs->s32_min_value || s32_val > rs->s32_max_value)
        violations |= DOMAIN_S32;

    uint64_t known_mask = ~rs->tnum_mask;
    if ((actual_value & known_mask) != (rs->tnum_value & known_mask))
        violations |= DOMAIN_TNUM;

    return violations;
}

/* ── Detailed bounds check (multi-path aware) ────────────────────── */

/*
 * The verifier may visit the same instruction on multiple execution paths,
 * each with different register states. We store ALL visits. At runtime,
 * only ONE path actually executes. So the actual value must satisfy AT LEAST
 * ONE path's constraints. We return a violation only if ALL paths are violated.
 */
int check_reg_bounds_detailed(const struct parsed_verifier_log *plog,
                              int insn_idx, int reg_num,
                              uint64_t actual_value)
{
    if (reg_num < 0 || reg_num >= MAX_BPF_REGS)
        return -1;

    /* Collect ALL entries for this insn_idx */
    int found_any = 0;
    int combined_violations = 0x1F;  /* start with all domains violated */

    for (int i = 0; i < plog->num_insns; i++) {
        if (plog->insns[i].insn_idx != insn_idx || !plog->insns[i].valid)
            continue;

        const struct reg_state *rs = &plog->insns[i].regs[reg_num];
        if (!rs->present || rs->type != REG_SCALAR_VALUE)
            continue;

        found_any = 1;

        int v = check_bounds_one(rs, actual_value);
        if (v == 0)
            return 0;  /* Value satisfies this path → no violation */

        /* Accumulate: only domains that are violated on ALL paths remain */
        combined_violations &= v;
    }

    if (!found_any)
        return -1;

    return combined_violations;
}

/* ── Well-formedness checks ──────────────────────────────────────── */

int check_reg_wellformedness(const struct reg_state *rs)
{
    if (!rs->present || rs->type != REG_SCALAR_VALUE)
        return 0;  /* nothing to check for non-scalars */

    int flags = 0;

    /* tnum invariant: known bits must not overlap unknown bits.
     * The value field should only have bits set where mask is 0.
     * Reference: tnum paper (CGO'22) §3, Definition 1 */
    if ((rs->tnum_value & rs->tnum_mask) != 0)
        flags |= WF_TNUM_OVERLAP;

    /* Range ordering (min <= max for all domains) */
    if (rs->umin_value > rs->umax_value)
        flags |= WF_U64_ORDER;
    if (rs->smin_value > rs->smax_value)
        flags |= WF_S64_ORDER;
    if (rs->u32_min_value > rs->u32_max_value)
        flags |= WF_U32_ORDER;
    if (rs->s32_min_value > rs->s32_max_value)
        flags |= WF_S32_ORDER;

    /* tnum-range consistency (64-bit unsigned):
     * - umin must be >= tnum_value (known bits set a floor)
     * - umax must be <= tnum_value | tnum_mask (unknown bits set a ceiling)
     * Reference: kernel __reg_bound_offset(), tnum paper §3 Thm 1 */
    if (rs->umin_value < rs->tnum_value)
        flags |= WF_TNUM_UMIN;
    if (rs->umax_value > (rs->tnum_value | rs->tnum_mask))
        flags |= WF_TNUM_UMAX;

    /* tnum-range consistency (32-bit unsigned):
     * Same as above but for lower 32 bits.
     * Only check if 32-bit bounds were explicitly parsed from the log.
     * When the verifier log omits them, they're at default (full range),
     * which would trigger false WF violations against tnum. */
    if (rs->explicit_32bit) {
        uint32_t tnum_val32 = (uint32_t)rs->tnum_value;
        uint32_t tnum_mask32 = (uint32_t)rs->tnum_mask;
        if (rs->u32_min_value < tnum_val32)
            flags |= WF_TNUM_U32MIN;
        if (rs->u32_max_value > (tnum_val32 | tnum_mask32))
            flags |= WF_TNUM_U32MAX;
    }

    /* Cross-domain signed/unsigned consistency (64-bit):
     * If smin >= 0, then the value is non-negative, so umax should
     * be at most (uint64_t)smax. Similarly umin >= (uint64_t)smin. */
    if (rs->smin_value >= 0 && rs->umax_value != UINT64_MAX) {
        if (rs->umin_value < (uint64_t)rs->smin_value ||
            rs->umax_value > (uint64_t)rs->smax_value)
            flags |= WF_CROSS_SIGN_U64;
    }

    /* Cross-domain signed/unsigned consistency (32-bit) — only if explicit */
    if (rs->explicit_32bit &&
        rs->s32_min_value >= 0 && rs->u32_max_value != UINT32_MAX) {
        if (rs->u32_min_value < (uint32_t)rs->s32_min_value ||
            rs->u32_max_value > (uint32_t)rs->s32_max_value)
            flags |= WF_CROSS_SIGN_U32;
    }

    return flags;
}

/* ── Pretty printing ─────────────────────────────────────────────── */

void print_reg_state(const struct reg_state *rs, int reg_num)
{
    if (!rs->present)
        return;

    printf("  R%d: ", reg_num);
    switch (rs->type) {
    case REG_SCALAR_VALUE:
        printf("scalar(");
        printf("smin=%" PRId64 ",smax=%" PRId64, rs->smin_value, rs->smax_value);
        printf(",umin=%" PRIu64 ",umax=%" PRIu64, rs->umin_value, rs->umax_value);
        if (rs->s32_min_value != INT32_MIN || rs->s32_max_value != INT32_MAX)
            printf(",s32_min=%d,s32_max=%d", rs->s32_min_value, rs->s32_max_value);
        if (rs->u32_min_value != 0 || rs->u32_max_value != UINT32_MAX)
            printf(",u32_min=%u,u32_max=%u", rs->u32_min_value, rs->u32_max_value);
        printf(",var_off=(0x%" PRIx64 "; 0x%" PRIx64 ")", rs->tnum_value, rs->tnum_mask);
        printf(")");
        break;
    case REG_PTR_TO_CTX:           printf("ctx");                break;
    case REG_PTR_TO_MAP_VALUE:     printf("map_value");          break;
    case REG_PTR_TO_MAP_VALUE_OR_NULL: printf("map_value_or_null"); break;
    case REG_PTR_TO_STACK:         printf("fp");                 break;
    case REG_PTR_TO_PACKET:        printf("pkt");                break;
    case REG_PTR_TO_PACKET_END:    printf("pkt_end");            break;
    default:                       printf("other");              break;
    }
    printf("\n");
}

void print_parsed_log_summary(const struct parsed_verifier_log *plog)
{
    printf("=== Parsed Verifier Log ===\n");
    printf("Result: %s\n", plog->accepted ? "ACCEPTED" : "REJECTED");
    if (!plog->accepted && plog->reject_reason[0])
        printf("Reason: %s\n", plog->reject_reason);
    printf("Insns processed: %d\n", plog->insns_processed);
    printf("Total states: %d, Peak states: %d\n",
           plog->total_states, plog->peak_states);
    printf("Tracked instruction points: %d\n", plog->num_insns);

    for (int i = 0; i < plog->num_insns; i++) {
        const struct insn_state *is = &plog->insns[i];
        if (!is->valid) continue;
        printf("\n--- insn #%d ---\n", is->insn_idx);
        for (int r = 0; r < MAX_BPF_REGS; r++)
            print_reg_state(&is->regs[r], r);
    }
}
