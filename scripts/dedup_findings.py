#!/usr/bin/env python3
"""
Deduplicate and classify eBPF fuzzer findings by root cause.

Usage:
    python3 scripts/dedup_findings.py [findings_dir]

Dedup strategy (3 levels):
  Level 1: Exact seed+insn+reg → eliminate file-level duplicates
  Level 2: WF signature + bounds pattern → group same root cause across seeds
  Level 3: Instruction opcode chain → identify structural trigger patterns
"""

import os
import re
import sys
import json
import hashlib
from collections import defaultdict, Counter
from dataclasses import dataclass, field, asdict
from typing import Optional


# --- BPF opcode helpers ---

BPF_CLASS_MASK = 0x07
BPF_ALU   = 0x04
BPF_JMP   = 0x05
BPF_ALU64 = 0x07
BPF_JMP32 = 0x06

BPF_OP_MASK = 0xf0
BPF_AND = 0x40
BPF_OR  = 0x40  # same as AND? No:
# Correcting: BPF_ADD=0x00, BPF_SUB=0x10, BPF_MUL=0x20, BPF_DIV=0x30,
# BPF_OR=0x40, BPF_AND=0x50, BPF_LSH=0x60, BPF_RSH=0x70, BPF_NEG=0x80,
# BPF_MOD=0x90, BPF_XOR=0xa0, BPF_MOV=0xb0, BPF_ARSH=0xc0

ALU_OPS = {
    0x00: "ADD", 0x10: "SUB", 0x20: "MUL", 0x30: "DIV",
    0x40: "OR",  0x50: "AND", 0x60: "LSH", 0x70: "RSH",
    0x80: "NEG", 0x90: "MOD", 0xa0: "XOR", 0xb0: "MOV",
    0xc0: "ARSH"
}

JMP_OPS = {
    0x00: "JA",   0x10: "JEQ",  0x20: "JGT",  0x30: "JGE",
    0x40: "JSET", 0x50: "JNE",  0x60: "JSGT", 0x70: "JSGE",
    0x80: "CALL", 0x90: "EXIT", 0xa0: "JLT",  0xb0: "JLE",
    0xc0: "JSLT", 0xd0: "JSLE"
}

def decode_opcode(code):
    """Return (class_name, op_name) for an opcode."""
    cls = code & BPF_CLASS_MASK
    op = code & BPF_OP_MASK
    src = (code >> 3) & 1  # K=0, X=1

    if cls == BPF_ALU:
        return ("ALU32", ALU_OPS.get(op, f"?{op:#x}"))
    elif cls == BPF_ALU64:
        return ("ALU64", ALU_OPS.get(op, f"?{op:#x}"))
    elif cls == BPF_JMP:
        return ("JMP", JMP_OPS.get(op, f"?{op:#x}"))
    elif cls == BPF_JMP32:
        return ("JMP32", JMP_OPS.get(op, f"?{op:#x}"))
    else:
        classes = {0: "LD", 1: "LDX", 2: "ST", 3: "STX"}
        return (classes.get(cls, f"CLS{cls}"), f"op{op:#x}")


# --- WF flag definitions ---

WF_FLAGS = {
    0x001: "TNUM_OVERLAP",
    0x002: "U64_ORDER",
    0x004: "S64_ORDER",
    0x008: "U32_ORDER",
    0x010: "S32_ORDER",
    0x020: "TNUM_UMIN",
    0x040: "TNUM_UMAX",
    0x080: "TNUM_U32MIN",
    0x100: "TNUM_U32MAX",
    0x200: "CROSS_SIGN_U64",
    0x400: "CROSS_SIGN_U32",
}

def wf_flags_str(flags):
    parts = []
    for bit, name in sorted(WF_FLAGS.items()):
        if flags & bit:
            parts.append(name)
    return "|".join(parts) if parts else f"0x{flags:x}"


# --- Finding record ---

@dataclass
class Finding:
    filepath: str
    tag: str            # e.g. "mut_vprobe_inverted"
    seed: int
    insn_idx: int
    reg: int
    wf_flags: int
    # Declared bounds
    u32_min: Optional[int] = None
    u32_max: Optional[int] = None
    s32_min: Optional[int] = None
    s32_max: Optional[int] = None
    # Runtime value
    runtime_u32: Optional[int] = None
    runtime_s32: Optional[int] = None
    # Program
    num_insns: int = 0
    insn_opcodes: list = field(default_factory=list)  # list of (code, dst, src, off, imm)
    # Classification
    root_cause_class: str = ""
    trigger_chain: str = ""


# --- Parser ---

def parse_finding(filepath):
    """Parse a finding log file into a Finding record."""
    fname = os.path.basename(filepath)

    # Extract tag and basic info from filename
    # Format: {tag}_{seed}_insn{idx}_R{reg}.log
    m = re.match(r'^(.+?)_(\d+)_insn(\d+)_R(\d+)\.log$', fname)
    if not m:
        return None

    tag = m.group(1)
    seed = int(m.group(2))
    insn_idx = int(m.group(3))
    reg = int(m.group(4))

    try:
        with open(filepath, 'r') as f:
            content = f.read()
    except Exception:
        return None

    finding = Finding(
        filepath=filepath, tag=tag, seed=seed,
        insn_idx=insn_idx, reg=reg, wf_flags=0
    )

    # Parse wf flags
    m = re.search(r'wf=0x([0-9a-fA-F]+)', content)
    if m:
        finding.wf_flags = int(m.group(1), 16)

    # Parse runtime value
    m = re.search(r'Runtime u32: 0x([0-9a-fA-F]+) \((\d+)\) s32=(-?\d+)', content)
    if m:
        finding.runtime_u32 = int(m.group(2))
        finding.runtime_s32 = int(m.group(3))

    # Parse declared bounds
    m = re.search(r'Declared u32: \[(\d+), (\d+)\]', content)
    if m:
        finding.u32_min = int(m.group(1))
        finding.u32_max = int(m.group(2))

    m = re.search(r'Declared s32: \[(-?\d+), (-?\d+)\]', content)
    if m:
        finding.s32_min = int(m.group(1))
        finding.s32_max = int(m.group(2))

    # Parse program instructions
    insns = re.findall(
        r'\[\s*(\d+)\] code=0x([0-9a-fA-F]+) dst=(\d+) src=(\d+) off=(-?\d+) imm=(-?\d+)',
        content
    )
    finding.num_insns = len(insns)
    finding.insn_opcodes = [
        (int(code, 16), int(dst), int(src), int(off), int(imm))
        for idx, code, dst, src, off, imm in insns
    ]

    return finding


# --- Root cause classification ---

def classify_trigger_chain(finding):
    """
    Analyze the instruction sequence leading to the violated register
    to identify the root cause pattern.
    """
    if not finding.insn_opcodes or finding.insn_idx >= len(finding.insn_opcodes):
        return "unknown", "unknown"

    # Look at instructions from header_end to insn_idx
    # Header is typically: r0=call(7), r_i = r0 or MOV imm, LSH 32, OR imm
    # Find where body starts (after last MOV imm in initial sequence)
    header_end = 0
    for i, (code, dst, src, off, imm) in enumerate(finding.insn_opcodes):
        cls_name, op_name = decode_opcode(code)
        if cls_name in ("ALU64", "ALU32") and op_name == "MOV" and src == 0 and i < 2:
            header_end = i + 1
        elif cls_name == "ALU64" and op_name == "MOV" and (code & 0x08) == 0:
            # MOV imm (BPF_K)
            if i < 12:  # Still in header region
                header_end = i + 1
        else:
            break

    # Extract the chain of ALU/JMP ops on the violated register
    target_reg = finding.reg
    chain = []
    for i in range(max(header_end, 0), min(finding.insn_idx + 1, len(finding.insn_opcodes))):
        code, dst, src, off, imm = finding.insn_opcodes[i]
        cls_name, op_name = decode_opcode(code)

        if dst == target_reg or src == target_reg:
            chain.append(f"{cls_name}.{op_name}")

    trigger = " → ".join(chain[-6:]) if chain else "none"

    # Classify root cause
    alu32_bitwise = sum(1 for c in chain if c.startswith("ALU32.") and
                        any(c.endswith(op) for op in ("AND", "OR", "XOR")))
    alu64_bitwise = sum(1 for c in chain if c.startswith("ALU64.") and
                        any(c.endswith(op) for op in ("AND", "OR", "XOR")))
    has_lsh32 = any(c == "ALU64.LSH" for c in chain)
    has_branch = any(c.startswith("JMP") for c in chain)
    has_call = any(c.startswith("JMP.CALL") for c in chain)

    # CVE-2021-3490 class: prandom << 32 | known, then ALU32 bitwise
    if has_call and has_lsh32 and alu32_bitwise > 0:
        root_cause = "CVE-2021-3490-class:scalar32_bitwise"
    elif alu32_bitwise >= 2 and not has_call:
        root_cause = "ALU32-chain-bitwise"
    elif has_branch and alu32_bitwise > 0:
        root_cause = "branch-refine+ALU32"
    elif has_branch and alu64_bitwise > 0:
        root_cause = "branch-refine+ALU64"
    elif has_lsh32 and alu64_bitwise > 0:
        root_cause = "shift+ALU64-bitwise"
    elif has_branch:
        root_cause = "branch-refine-only"
    elif alu32_bitwise > 0:
        root_cause = "ALU32-bitwise-single"
    elif alu64_bitwise > 0:
        root_cause = "ALU64-bitwise"
    else:
        root_cause = "other"

    return root_cause, trigger


def bounds_signature(finding):
    """
    Create a signature from bounds pattern to group structurally similar violations.
    """
    parts = [f"wf={finding.wf_flags:#x}"]

    # Classify bounds relationship
    if finding.u32_min is not None and finding.u32_max is not None:
        if finding.u32_min > finding.u32_max:
            parts.append("u32:inverted")
        elif finding.u32_min == finding.u32_max:
            parts.append(f"u32:const={finding.u32_min}")
        else:
            parts.append(f"u32:range")

    if finding.s32_min is not None and finding.s32_max is not None:
        if finding.s32_min > finding.s32_max:
            parts.append("s32:inverted")
        elif finding.s32_min == finding.s32_max:
            parts.append(f"s32:const={finding.s32_min}")
        else:
            parts.append("s32:range")

    return "|".join(parts)


# --- Main analysis ---

def analyze_findings(findings_dir):
    files = sorted(os.listdir(findings_dir))
    log_files = [f for f in files if f.endswith('.log')]

    print(f"Parsing {len(log_files)} finding files...")

    findings = []
    parse_errors = 0
    for fname in log_files:
        f = parse_finding(os.path.join(findings_dir, fname))
        if f:
            findings.append(f)
        else:
            parse_errors += 1

    print(f"Parsed: {len(findings)}, Parse errors: {parse_errors}")
    print()

    # --- Level 1: By tag ---
    by_tag = Counter(f.tag for f in findings)
    print("=== Findings by Type ===")
    for tag, count in by_tag.most_common():
        print(f"  {tag}: {count}")
    print()

    # Filter to VP-confirmed findings only for deep analysis
    vp_findings = [f for f in findings if 'vprobe' in f.tag]
    wf_findings = [f for f in findings if f.tag.startswith(('wf_violation', 'mut_wf'))]

    print(f"VP-confirmed: {len(vp_findings)}")
    print(f"WF-only (unconfirmed): {len(wf_findings)}")
    print()

    # --- Level 2: Dedup by seed ---
    # Same seed+insn+reg is a duplicate
    seen_keys = set()
    unique_vp = []
    for f in vp_findings:
        key = (f.seed, f.insn_idx, f.reg)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_vp.append(f)

    print(f"=== Level 1 Dedup (seed+insn+reg) ===")
    print(f"  VP before: {len(vp_findings)}")
    print(f"  VP after:  {len(unique_vp)}")
    print()

    # Further dedup: same seed, different insn/reg → same program
    by_seed = defaultdict(list)
    for f in unique_vp:
        by_seed[f.seed].append(f)

    print(f"=== Level 2 Dedup (unique seeds) ===")
    print(f"  Unique seeds: {len(by_seed)}")
    multi_reg = {s: fs for s, fs in by_seed.items() if len(fs) > 1}
    print(f"  Seeds with multi-reg VP: {len(multi_reg)}")
    if multi_reg:
        for seed, fs in sorted(multi_reg.items())[:5]:
            regs = [(f.insn_idx, f.reg, f.tag.split('_')[-1]) for f in fs]
            print(f"    seed={seed}: {regs}")
    print()

    # --- Level 3: Root cause classification ---
    print(f"=== Root Cause Classification ===")
    for f in unique_vp:
        f.root_cause_class, f.trigger_chain = classify_trigger_chain(f)

    rc_counter = Counter(f.root_cause_class for f in unique_vp)
    for rc, count in rc_counter.most_common():
        print(f"  {rc}: {count}")
    print()

    # --- Level 4: Bounds signature clustering ---
    print(f"=== Bounds Signature Clusters ===")
    sig_groups = defaultdict(list)
    for f in unique_vp:
        sig = bounds_signature(f)
        sig_groups[sig].append(f)

    for sig, group in sorted(sig_groups.items(), key=lambda x: -len(x[1])):
        rcs = Counter(f.root_cause_class for f in group)
        tags = Counter(f.tag for f in group)
        print(f"  [{len(group):4d}] {sig}")
        print(f"         tags: {dict(tags)}")
        print(f"         root causes: {dict(rcs)}")
        if len(group) <= 3:
            for f in group:
                print(f"         seed={f.seed} insn={f.insn_idx} R{f.reg} chain: {f.trigger_chain}")
    print()

    # --- Verdict-specific analysis ---
    inverted = [f for f in unique_vp if 'inverted' in f.tag]
    mismatch = [f for f in unique_vp if 'mismatch' in f.tag]
    crosssign = [f for f in unique_vp if 'crosssign' in f.tag]

    if inverted:
        print(f"=== VP INVERTED Analysis ({len(inverted)}) ===")
        inv_rc = Counter(f.root_cause_class for f in inverted)
        for rc, count in inv_rc.most_common():
            print(f"  {rc}: {count}")
            # Show example trigger chain for each root cause
            example = next(f for f in inverted if f.root_cause_class == rc)
            print(f"    example: seed={example.seed} insn={example.insn_idx} R{example.reg}")
            print(f"    chain: {example.trigger_chain}")
            if example.u32_min is not None:
                print(f"    bounds: u32=[{example.u32_min}, {example.u32_max}] "
                      f"s32=[{example.s32_min}, {example.s32_max}]")
                print(f"    runtime: u32={example.runtime_u32} s32={example.runtime_s32}")
        print()

    if mismatch:
        print(f"=== VP MISMATCH Analysis ({len(mismatch)}) ===")
        mm_rc = Counter(f.root_cause_class for f in mismatch)
        for rc, count in mm_rc.most_common():
            print(f"  {rc}: {count}")
            example = next(f for f in mismatch if f.root_cause_class == rc)
            print(f"    example: seed={example.seed} insn={example.insn_idx} R{example.reg}")
            print(f"    chain: {example.trigger_chain}")
            if example.u32_min is not None:
                print(f"    bounds: u32=[{example.u32_min}, {example.u32_max}] "
                      f"s32=[{example.s32_min}, {example.s32_max}]")
                print(f"    runtime: u32={example.runtime_u32} s32={example.runtime_s32}")
        print()

    if crosssign:
        print(f"=== VP CROSS-SIGN Analysis ({len(crosssign)}) ===")
        cs_rc = Counter(f.root_cause_class for f in crosssign)
        for rc, count in cs_rc.most_common():
            print(f"  {rc}: {count}")
            example = next(f for f in crosssign if f.root_cause_class == rc)
            print(f"    example: seed={example.seed} insn={example.insn_idx} R{example.reg}")
            print(f"    chain: {example.trigger_chain}")
        print()

    # --- Summary ---
    print("=" * 60)
    print("DEDUP SUMMARY")
    print("=" * 60)
    print(f"Total finding files:     {len(findings)}")
    print(f"VP-confirmed findings:   {len(vp_findings)}")
    print(f"  After seed dedup:      {len(unique_vp)}")
    print(f"  Unique seeds:          {len(by_seed)}")
    print(f"  Unique root causes:    {len(rc_counter)}")
    print(f"  Unique bounds sigs:    {len(sig_groups)}")
    print()
    print("Root cause distribution:")
    for rc, count in rc_counter.most_common():
        pct = 100.0 * count / len(unique_vp) if unique_vp else 0
        print(f"  {rc}: {count} ({pct:.1f}%)")
    print()

    # Write JSON summary
    summary = {
        "total_files": len(findings),
        "vp_confirmed": len(vp_findings),
        "vp_after_seed_dedup": len(unique_vp),
        "unique_seeds": len(by_seed),
        "root_cause_distribution": dict(rc_counter.most_common()),
        "bounds_signatures": len(sig_groups),
        "by_verdict": {
            "inverted": len(inverted),
            "mismatch": len(mismatch),
            "crosssign": len(crosssign),
        },
    }

    json_path = os.path.join(findings_dir, "dedup_summary.json")
    with open(json_path, 'w') as f:
        json.dump(summary, f, indent=2)
    print(f"Summary written to: {json_path}")


if __name__ == '__main__':
    findings_dir = sys.argv[1] if len(sys.argv) > 1 else "findings"
    if not os.path.isdir(findings_dir):
        print(f"Error: {findings_dir} is not a directory")
        sys.exit(1)
    analyze_findings(findings_dir)
