/*
 * dump_programs.c — Dump generated and mutated programs in readable format
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include "src/common/ebpf_inst.h"
#include "src/generators/generator.h"
#include "src/verifier/mutation.h"
#include "src/verifier/coverage.h"

/* ── Disassembler ─────────────────────────────────────────────────── */

static const char *alu_op_name(int op)
{
    switch (op) {
    case BPF_ADD: return "ADD"; case BPF_SUB: return "SUB";
    case BPF_MUL: return "MUL"; case BPF_DIV: return "DIV";
    case BPF_OR:  return "OR";  case BPF_AND: return "AND";
    case BPF_LSH: return "LSH"; case BPF_RSH: return "RSH";
    case BPF_NEG: return "NEG"; case BPF_MOD: return "MOD";
    case BPF_XOR: return "XOR"; case BPF_MOV: return "MOV";
    case BPF_ARSH:return "ARSH";
    default: return "???";
    }
}

static const char *jmp_op_name(int op)
{
    switch (op) {
    case BPF_JA:   return "JA";   case BPF_JEQ:  return "JEQ";
    case BPF_JGT:  return "JGT";  case BPF_JGE:  return "JGE";
    case BPF_JSET: return "JSET"; case BPF_JNE:  return "JNE";
    case BPF_JSGT: return "JSGT"; case BPF_JSGE: return "JSGE";
    case BPF_JLT:  return "JLT";  case BPF_JLE:  return "JLE";
    case BPF_JSLT: return "JSLT"; case BPF_JSLE: return "JSLE";
    default: return "J???";
    }
}

static const char *size_name(int sz)
{
    switch (sz) {
    case BPF_B:  return "u8";  case BPF_H:  return "u16";
    case BPF_W:  return "u32"; case BPF_DW: return "u64";
    default: return "?";
    }
}

static const char *helper_name(int id)
{
    switch (id) {
    case 1: return "map_lookup_elem";
    case 2: return "map_update_elem";
    case 3: return "map_delete_elem";
    case 7: return "get_prandom_u32";
    case 5: return "ktime_get_ns";
    case 8: return "get_smp_processor_id";
    default: return "???";
    }
}

static void disasm_insn(const struct bpf_insn *insn, int idx, int header_len, int body_end)
{
    uint8_t code = insn->code;
    uint8_t cls = code & 0x07;
    uint8_t op = code & 0xf0;
    uint8_t src_k = code & 0x08;

    /* Section marker */
    const char *section = "";
    if (idx == 0) section = " <header>";
    else if (idx == header_len) section = " <body>";
    else if (idx == body_end) section = " <footer>";

    printf("  [%3d]%s ", idx, section);

    if (cls == BPF_ALU64 || cls == BPF_ALU) {
        const char *w = (cls == BPF_ALU) ? "32" : "";
        if (src_k)
            printf("%s%s R%d, R%d\n", alu_op_name(op), w, insn->dst_reg, insn->src_reg);
        else
            printf("%s%s R%d, %d\n", alu_op_name(op), w, insn->dst_reg, insn->imm);
    } else if (cls == BPF_JMP || cls == BPF_JMP32) {
        const char *w = (cls == BPF_JMP32) ? "32" : "";
        if (op == BPF_JA && cls == BPF_JMP)
            printf("JA +%d (goto [%d])\n", insn->off, idx + 1 + insn->off);
        else if (code == (BPF_JMP | BPF_EXIT))
            printf("EXIT\n");
        else if (code == (BPF_JMP | BPF_CALL))
            printf("CALL %s (#%d)\n", helper_name(insn->imm), insn->imm);
        else if (src_k)
            printf("%s%s R%d, R%d, +%d (goto [%d])\n",
                   jmp_op_name(op), w, insn->dst_reg, insn->src_reg,
                   insn->off, idx + 1 + insn->off);
        else
            printf("%s%s R%d, %d, +%d (goto [%d])\n",
                   jmp_op_name(op), w, insn->dst_reg, insn->imm,
                   insn->off, idx + 1 + insn->off);
    } else if (cls == BPF_LDX) {
        printf("LDX %s R%d, [R%d%+d]\n",
               size_name(code & 0x18), insn->dst_reg, insn->src_reg, insn->off);
    } else if (cls == BPF_STX) {
        printf("STX %s [R%d%+d], R%d\n",
               size_name(code & 0x18), insn->dst_reg, insn->off, insn->src_reg);
    } else if (cls == BPF_ST) {
        printf("ST %s [R%d%+d], %d\n",
               size_name(code & 0x18), insn->dst_reg, insn->off, insn->imm);
    } else if (code == (BPF_LD | BPF_DW | BPF_IMM)) {
        int64_t imm64 = (uint32_t)insn->imm | ((int64_t)(insn+1)->imm << 32);
        if (insn->src_reg == 1)
            printf("LD_MAP_FD R%d, fd=%d\n", insn->dst_reg, insn->imm);
        else
            printf("LD_IMM64 R%d, 0x%lx\n", insn->dst_reg, (long)imm64);
    } else if (code == 0x00) {
        printf("(LD_IMM64 continuation)\n");
    } else {
        printf("??? code=0x%02x dst=%d src=%d off=%d imm=%d\n",
               code, insn->dst_reg, insn->src_reg, insn->off, insn->imm);
    }
}

static void dump_program(const char *label, const struct bpf_insn *insns, int len,
                          int header_len, int body_end)
{
    printf("\n━━━ %s (%d insns, header=%d, body_end=%d) ━━━\n",
           label, len, header_len, body_end);
    for (int i = 0; i < len; i++)
        disasm_insn(&insns[i], i, header_len, body_end);
}

/* ── Main ─────────────────────────────────────────────────────────── */

int main(void)
{
    struct rng_state rng;
    struct gen_config cfg;
    struct gen_result gen;

    gen_config_default(&cfg);
    cfg.fuzz_map_fd = 42;  /* fake fd for display */
    cfg.complexity = 2;

    /* ── Seed programs from each generator ─────────────────────── */
    printf("╔══════════════════════════════════════════════╗\n");
    printf("║         SEED PROGRAMS (generated)            ║\n");
    printf("╚══════════════════════════════════════════════╝\n");

    /* random_body without map */
    cfg.fuzz_map_fd = -1;
    rng_init(&rng, 1001);
    gen_result_init(&gen);
    gen_random_body(&cfg, &gen, &rng);
    int hl = 9, be = gen.prog.len - 2;
    dump_program("gen_random_body (no map)", gen.prog.insns, gen.prog.len, hl, be);

    /* random_body with map */
    cfg.fuzz_map_fd = 42;
    rng_init(&rng, 1002);
    gen_result_init(&gen);
    gen_random_body(&cfg, &gen, &rng);
    hl = 9;
    /* detect if map header exists */
    for (int i = 0; i < gen.prog.len && i < 30; i++) {
        if (gen.prog.insns[i].code == (BPF_JMP | BPF_CALL) &&
            gen.prog.insns[i].imm == 1) {
            hl = i + 10;  /* approximate: CALL + NULL check + MOV + 5 restores */
            break;
        }
    }
    be = gen.prog.len - 2;
    dump_program("gen_random_body (with map)", gen.prog.insns, gen.prog.len, hl, be);

    /* Try a few seeds to find one that has map header */
    for (int seed = 1002; seed < 1020; seed++) {
        cfg.fuzz_map_fd = 42;
        rng_init(&rng, seed);
        gen_result_init(&gen);
        gen_random_body(&cfg, &gen, &rng);
        int has_map = 0;
        for (int i = 0; i < gen.prog.len && i < 30; i++) {
            if (gen.prog.insns[i].code == (BPF_JMP | BPF_CALL) &&
                gen.prog.insns[i].imm == 1) { has_map = 1; break; }
        }
        if (has_map) {
            /* Find the actual header length */
            hl = 0;
            for (int i = 0; i < gen.prog.len; i++) {
                uint8_t c = gen.prog.insns[i].code;
                if (c == (BPF_ALU64|BPF_MOV|BPF_K) || c == (BPF_ALU64|BPF_MOV|BPF_X) ||
                    (c & 0x07) == BPF_STX || (c & 0x07) == BPF_ST ||
                    c == (BPF_LD|BPF_DW|BPF_IMM) || c == 0x00 ||
                    c == (BPF_ALU64|BPF_ADD|BPF_K) || c == (BPF_JMP|BPF_CALL) ||
                    c == (BPF_JMP|BPF_JNE|BPF_K) || c == (BPF_JMP|BPF_JEQ|BPF_K) ||
                    c == (BPF_JMP|BPF_EXIT) || c == (BPF_JMP|BPF_JA))
                    hl = i + 1;
                else break;
            }
            be = gen.prog.len - 2;
            char label[64];
            snprintf(label, sizeof(label), "gen_random_body (with MAP, seed=%d)", seed);
            dump_program(label, gen.prog.insns, gen.prog.len, hl, be);
            break;
        }
    }

    /* alu32 */
    cfg.fuzz_map_fd = -1;
    rng_init(&rng, 2001);
    gen_result_init(&gen);
    gen_alu32_bitwise(&cfg, &gen, &rng);
    dump_program("gen_alu32_bitwise", gen.prog.insns, gen.prog.len, 0, gen.prog.len);

    /* boundary */
    rng_init(&rng, 3001);
    gen_result_init(&gen);
    gen_32_64_boundary(&cfg, &gen, &rng);
    dump_program("gen_32_64_boundary", gen.prog.insns, gen.prog.len, 0, gen.prog.len);

    /* micro */
    rng_init(&rng, 4001);
    gen_result_init(&gen);
    gen_micro(&cfg, &gen, &rng);
    dump_program("gen_micro", gen.prog.insns, gen.prog.len, 0, gen.prog.len);

    /* ── Mutated programs ──────────────────────────────────────── */
    printf("\n╔══════════════════════════════════════════════╗\n");
    printf("║         MUTATED PROGRAMS                     ║\n");
    printf("╚══════════════════════════════════════════════╝\n");

    /* Generate a seed program, then mutate it several times */
    cfg.fuzz_map_fd = -1;
    rng_init(&rng, 5001);
    gen_result_init(&gen);
    gen_random_body(&cfg, &gen, &rng);

    struct mutation_buf mb;
    memcpy(mb.insns, gen.prog.insns, gen.prog.len * sizeof(struct bpf_insn));
    mb.len = gen.prog.len;
    mb.header_len = 9;
    mb.body_end = gen.prog.len - 2;
    mb.has_map_ptr = 0;

    dump_program("ORIGINAL (before mutation)", mb.insns, mb.len, mb.header_len, mb.body_end);

    /* Create a minimal corpus for splice */
    static struct corpus corpus;
    corpus_init(&corpus);
    corpus_push(&corpus, gen.prog.insns, gen.prog.len, mb.header_len, mb.body_end, 0, 1);

    /* Generate another and add to corpus */
    rng_init(&rng, 5002);
    gen_result_init(&gen);
    gen_random_body(&cfg, &gen, &rng);
    corpus_push(&corpus, gen.prog.insns, gen.prog.len, 9, gen.prog.len - 2, 0, 1);

    /* Now mutate the original 3 times, showing each step */
    for (int round = 1; round <= 3; round++) {
        rng_init(&rng, 5000 + round * 100);
        mutate_and_repair(&mb, &corpus, &rng);

        char label[64];
        snprintf(label, sizeof(label), "After mutation round %d", round);
        dump_program(label, mb.insns, mb.len, mb.header_len, mb.body_end);
    }

    return 0;
}
