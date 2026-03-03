# eBPF Fuzzing Research Project

## 项目目标
针对 Linux 内核 eBPF 子系统的三个攻击面进行 fuzzing 研究，发现 correctness bug（不仅仅是 crash）：
1. **Verifier** — 静态验证器的 soundness/completeness bug
2. **JIT** — 多架构代码生成的语义不一致与布局错误
3. **Runtime/Helpers** — helper/map API 的内存安全、对象生命周期与并发竞态

## 威胁模型
攻击者为能在目标内核上加载并触发 eBPF 程序的用户，权限条件为以下之一：
- `kernel.unprivileged_bpf_disabled=0`（unprivileged BPF 启用，非主流默认）
- 拥有 CAP_BPF / CAP_PERFMON / CAP_NET_ADMIN 或 CAP_SYS_ADMIN

注意：主线内核若启用 `BPF_UNPRIV_DEFAULT_OFF`，则 `unprivileged_bpf_disabled` 默认为 2（禁止无特权 bpf()，管理员可改回）。容器环境中常以 CAP_SYS_ADMIN 兜底（因早期运行时对 CAP_BPF 支持不足），这会显著扩大攻击面。BPF token 机制（5.x+）允许在非 init user namespace 中进行 capability 检查，影响容器场景。

## 技术栈
- **语言**: C（核心生成器/harness）+ Python（编排/分析/可视化）
- **目标内核**: 6.x（建议 6.8+，verifier 变化快）
- **基础设施**: KCOV（覆盖率）, KASAN（OOB/UAF）, KMSAN（未初始化值）, KCSAN（竞态）
- **参考工具/框架**: Buzzer, BRF, BpfChecker, syzkaller, bpf-fuzzer (IOVisor), kBdysch
- **参考学术工作**: SEV (OSDI'24), SpecCheck/Veritas (SOSP'25), Agni (CAV'23), Jitterbug (OSDI'20), tnum 形式化 (CGO'22), DiffSpec (2025)
- **辅助工具**: bpftool, bpftrace, libbpf

## 建议目录结构
```
src/
  common/       — 共享：bpf syscall 封装、eBPF 指令定义、verifier log 解析
  generators/   — 结构化 eBPF 程序生成器（按模板/根因分类）
  verifier/     — Verifier fuzzing harness 与 oracle 实现
  jit/          — JIT 差分测试 harness（解释器 vs JIT）
  runtime/      — Runtime fuzzing（依赖链生成、并发模板、helper 遍历）
scripts/        — Python 编排/覆盖分析/结果可视化
seeds/          — 种子语料（selftests/bpf 提取 + CVE PoC + micro-seeds）
tests/          — 单元测试与回归
configs/        — 内核 .config、QEMU 启动脚本、VM 管理
docs/           — 技术参考文档（攻击面目标、CVE 根因、论文笔记）
```

## Oracle 优先级（从强到弱）
1. **Spec-based SMT oracle** — 将指令语义与安全性质编码为规范（SpecCheck/Veritas 路线，可引用 RFC 9669 作为 ISA 规格基线）
2. **State embedding oracle** — 抽象状态必须 over-approximate 所有具体状态，否则为 bug（SEV/OSDI'24 路线）
3. **Verifier log introspection** — 解析 verifier log 中的寄存器范围/类型声明，与运行时实际值对照（Buzzer VerifierLogParser 路线）
4. **差分 oracle** — 解释器 vs JIT / 跨 runtime 实现比较（BpfChecker 路线）
5. **Sanitizer oracle** — KASAN/KMSAN/KCSAN 兜底

## 重点覆盖的根因模式与对应 CVE
### Verifier
| 根因模式 | 代表 CVE | 关键机制 |
|----------|----------|----------|
| ALU32 bitwise bounds tracking | CVE-2021-3490 | AND/OR/XOR 的 32-bit bounds 未正确更新 |
| 32-bit subreg bounds 同步 | CVE-2020-8835 | 32-bit 操作寄存器边界限制不当 → OOB |
| scalar32 64-bit mishandle | CVE-2020-27194 | scalar32_min_max_or 使用 64-bit 值时 bounds 错误 |
| *_OR_NULL 指针算术 | CVE-2022-23222 | 对 OR_NULL 指针类型允许指针运算 → 提权 |
| fake_reg / tnum var_off | CVE-2024-41003 | fake register 与 var_off 交集/精化导致范围腐化 |
| State pruning unsound | CVE-2023-2163 | 不安全路径被剪枝标记为安全 → 任意读写/容器逃逸 |
| Sign extension 语义 | CVE-2017-16995 | check_alu_op 符号扩展错误 → 内存破坏 |

### JIT
| 根因模式 | 代表 CVE | 关键机制 |
|----------|----------|----------|
| Branch displacement 计算 | CVE-2021-29154 | x86 JIT 分支位移错误 → 内核态任意代码执行 |
| Two-pass codegen 不一致 | CVE-2025-37893 | LoongArch 第一遍 N 条/第二遍 N+1 → epilogue 错位 |
| Trampoline size 估算 | CVE-2025-38339 | powerpc dummy pass vs 最终布局的尺寸依赖 |
| 架构特定后端缺陷 | CVE-2021-20320 | s390 JIT 绕过 verifier |

### Runtime/Helpers
| 根因模式 | 代表 CVE | 关键机制 |
|----------|----------|----------|
| ringbuf reserve 未校验 | CVE-2021-3489 | reserve size 未检查是否 < ringbuf 大小 → OOB 写 |
| signed/unsigned 比较 OOB | CVE-2024-56614 | xsk_map_delete_elem 的 signed vs unsigned → OOB |
| test_run UAF | CVE-2025-21867 | bpf_prog_test_run 路径 use-after-free |
| map freeze/update 竞态 | CVE-2021-4001 | 缺锁导致修改已冻结 map |
| timer + PREEMPT_RT 竞态 | CVE-2025-21825 | bpf_timer 取消/释放时序问题 |

## Verifier 内部高价值代码路径
fuzzing 应重点覆盖 verifier.c 中：
- `regsafe()` / `states_equal()` — state pruning 核心判定
- `adjust_reg_min_max_vals()` — 算术后边界更新
- `coerce_reg_to_size()` — 寄存器宽度截断
- `__reg_bound_offset()` / `reg_bounds_sync()` — 多域同步
- `tnum_intersect()` / `tnum_range()` — tnum 抽象域
- `regs_refine_cond_op()` — 条件分支后的精化（fake_reg 相关）
- `check_mem_access()` — 内存访问检查
- `sanitize_ptr_alu()` — 指针算术清理

## 关键参考链接
- 内核 Verifier 文档: https://docs.kernel.org/bpf/verifier.html
- KCOV: https://docs.kernel.org/dev-tools/kcov.html
- KASAN: https://docs.kernel.org/dev-tools/kasan.html
- KCSAN: https://docs.kernel.org/dev-tools/kcsan.html
- KMSAN: https://docs.kernel.org/dev-tools/kmsan.html
- Buzzer 仓库: https://github.com/google/buzzer
- Buzzer 架构文档: https://github.com/google/buzzer/blob/main/docs/architecture/architecture.md
- BRF 仓库: https://github.com/trusslab/brf
- bpf-fuzzer: https://github.com/iovisor/bpf-fuzzer
- kBdysch: https://github.com/atrosinenko/kbdysch
- syzkaller: https://github.com/google/syzkaller
- SEV 论文: https://www.usenix.org/system/files/osdi24-sun-hao.pdf
- SpecCheck 论文: https://cs.uwaterloo.ca/~m285xu/assets/publication/ebpf_smt_fuzz-paper.pdf
- BRF 论文: https://arxiv.org/pdf/2305.08782
- Jitterbug 论文: https://www.usenix.org/system/files/osdi20-nelson.pdf
- BpfChecker 论文: https://yajin.org/papers/CCS2024_BpfChecker.pdf
- Agni 论文: https://people.cs.rutgers.edu/~santosh.nagarakatte/papers/agni-cav2023.pdf
- tnum 论文: https://people.cs.rutgers.edu/~sn349/papers/cgo-2022.pdf
- RFC 9669 (BPF ISA): https://www.rfc-editor.org/rfc/rfc9669
- BPF selftests README: https://www.kernel.org/doc/readme/tools-testing-selftests-bpf-README.rst
- Scannell eBPF fuzzing 实践: https://scannell.io/posts/ebpf-fuzzing/
- pchaigno State of eBPF Fuzzing (LPC'24): https://pchaigno.github.io/assets/Linux%20Plumbers%202024%20Fuzzing%20eBPF.pdf

## Multi-Agent Collaboration

Two AI agents work on this repo on separate branches:
- **`claude` branch** — Claude Code: oracles, parser, harness integration
- **`codex` branch** — Codex: generators, mutation engine, scripts

Workflow:
- `master` is the stable base. Each agent works on its own branch.
- **Before starting any task**, check what the other branch changed:
  `git log --oneline master..codex` or `git log --oneline master..claude`
  and `git diff master..codex -- <relevant files>` to understand new interfaces/changes.
- After completing work, commit to your own branch.
- The user merges branches to master when ready.

Build & test: `make && sudo ./verifier_harness -n 100 -v`
QEMU 5.11 VM: `ssh -p 10021 root@localhost`, repo at `/mnt/shared` via 9p.
