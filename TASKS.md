# eBPF Fuzzing 任务拆分（8-12 周）

本文件是 Claude Code 的任务索引。每个任务标注了前置依赖、预期产出和验收标准。
详细技术背景见 CLAUDE.md，各攻击面的根因/模板细节见 docs/ 下对应文档。

---

## Phase 0: 项目结构（第 0 周）
> 目标：建立代码仓库骨架，让后续每个任务有明确的文件归属。

- [ ] **T0.1** 初始化项目目录结构
  ```
  src/common/       — bpf syscall 封装(bpf_syscall.h)、eBPF 指令宏(ebpf_inst.h)、verifier log 解析(verifier_log.h/.c)
  src/generators/   — 程序生成器接口(generator.h) + 各模板实现
  src/verifier/     — verifier harness
  src/jit/          — jit diff harness
  src/runtime/      — runtime harness + 并发模板
  scripts/          — Python 编排/分析
  seeds/            — 种子语料
  tests/            — 单元测试
  configs/          — 内核 .config 模板、QEMU 脚本
  ```
- [ ] **T0.2** 编写 `src/common/ebpf_inst.h`：eBPF 指令结构体 + 构造宏（ALU64/ALU32/MOV/LDX/STX/JMP/JMP32/CALL/EXIT），需覆盖 ALU32 变体（这是 fuzzing 高频目标）
- [ ] **T0.3** 编写 `src/common/bpf_syscall.h`：封装 bpf() syscall（PROG_LOAD + verifier log 捕获、MAP_CREATE、MAP_UPDATE/LOOKUP/DELETE/FREEZE、PROG_TEST_RUN、LINK_CREATE）
- [ ] **T0.4** 编写 Makefile 或 CMakeLists.txt，确保各子目录可独立编译

---

## Phase 1: 平台落地与基线（第 1-2 周）
> 目标：搭建可 fuzzing 的内核 VM 环境，跑通 selftests/bpf 并建立覆盖基线。
> 第一里程碑：24 小时内跑出一个已知 CVE 的回归触发/拒绝用例。

- [ ] **T1.1** 内核构建配置
  - 编写 `configs/kernel.config`：启用 CONFIG_KCOV, CONFIG_KASAN, CONFIG_KMSAN, CONFIG_KCSAN, CONFIG_BPF, CONFIG_BPF_SYSCALL, CONFIG_BPF_JIT 等
  - 编写文档说明如何基于该 config 构建内核

- [ ] **T1.2** VM 环境搭建
  - 编写 `configs/qemu-run.sh`：QEMU 启动脚本（带 KCOV/KASAN 内核、共享文件系统、网络）
  - 或编写 syzkaller 风格的 VM 管理配置
  - 验收：能在 VM 中运行 `bpftool prog list`

- [ ] **T1.3** 跑通 BPF selftests 并采集基线
  - 在 VM 中运行 `tools/testing/selftests/bpf`（至少 test_verifier, test_progs）
  - 用 KCOV 采集 verifier 相关覆盖作为基线
  - 将 selftests 的 eBPF 程序提取为种子语料放入 `seeds/`
  - 验收：selftests 跑通 + baseline 覆盖数据记录

- [ ] **T1.4** 已知 CVE 回归验证（里程碑）
  - 选择一个 CVE 在受影响内核版本上复现（推荐选项见 docs/verifier-targets.md）
  - 产出最小化 C repro
  - 验收：能在受影响版本触发、在修复版本不触发

---

## Phase 2: Verifier 强 oracle fuzzing（第 3-6 周）
> 目标：实现结构化生成 + 至少一种强 oracle，系统性探索 verifier 深层状态。
> 详细根因模式见 docs/verifier-targets.md

- [ ] **T2.1** Verifier log 解析器 (`src/common/verifier_log.c`)
  - 解析 verbose log 中的寄存器范围声明（smin/smax/umin/umax/s32_*/u32_*/tnum）
  - 解析 accepted/rejected 状态、拒绝原因
  - 统计 states_processed / pruned_states
  - 验收：能正确解析 test_verifier 的 log 输出

- [ ] **T2.2** 程序生成器框架 (`src/generators/`)
  - 定义生成器接口：`generator_emit(config) → ebpf_program`
  - 实现基础随机合法程序生成（保证控制流合法、R10 只读、退出前有 BPF_EXIT）
  - 验收：生成的程序至少 30% 能通过 verifier 基础检查

- [ ] **T2.3** 定向模板库（按根因，每个模板一个文件）
  - `gen_alu32_bitwise.c` — ALU32 AND/OR/XOR + 子寄存器边界（对齐 CVE-2021-3490）
  - `gen_or_null_ptr.c` — map_lookup 返回 OR_NULL + 条件分支 + ptr arithmetic（对齐 CVE-2022-23222）
  - `gen_pruning_stress.c` — 多分支 + 表面等价但深层约束不同（对齐 CVE-2023-2163）
  - `gen_tnum_varoff.c` — 位运算制造 tnum 与区间矛盾（对齐 CVE-2024-41003）
  - `gen_32_64_boundary.c` — ALU32 设窄边界 + ALU64 读宽值（对齐 CVE-2020-8835）
  - 验收：每个模板的 verifier 通过率 > 20%，且能触达对应 verifier 代码路径

- [ ] **T2.4** Verifier fuzzing harness (`src/verifier/verifier_harness.c`)
  - 主循环：生成 → bpf(PROG_LOAD) + 捕获 log → oracle 判定 → 反馈/统计
  - 支持命令行选择模板、迭代次数、种子
  - 拒绝时调用 log 解析器提取原因，反馈给生成器（约束修复）
  - 验收：能持续运行 10k+ 迭代，输出统计（accepted rate, states processed 等）

- [ ] **T2.5** Oracle 实现（分层，至少实现第一层）
  - **Layer 1: Log introspection oracle**
    - 对已接受程序：在关键点通过 map 写入实际寄存器值
    - 用 PROG_TEST_RUN 执行，读取 map，与 log 中声明的范围比较
    - 实际值超出声明范围 → soundness bug 候选
  - **Layer 2: State embedding oracle**（进阶，参考 SEV/OSDI'24）
    - 对已接受程序 P 执行并采样具体状态 S
    - 合成 P'：在关键点插入"如果具体状态不在抽象范围内则触发 sink"
    - 如果 verifier 接受 P' 但 sink 被触发 → soundness bug
  - 验收：Layer 1 能在已知 CVE 的受影响版本上检测到 violation

- [ ] **T2.6** 覆盖与指标采集脚本 (`scripts/`)
  - KCOV 数据解析 + verifier 相关函数覆盖统计
  - 自定义指标：accepted rate, pruned states, tnum 非平凡比特数
  - 验收：能输出单次 fuzzing session 的覆盖报告

---

## Phase 3: JIT 差分与 two-pass 专项（第 7-9 周）
> 目标：构建解释器 vs JIT 差分测试框架，覆盖布局敏感路径。
> 详细根因模式见 docs/jit-targets.md

- [ ] **T3.1** JIT 差分 harness (`src/jit/jit_diff_harness.c`)
  - 切换 `/proc/sys/net/core/bpf_jit_enable`（0=解释器, 1=JIT）
  - 同一程序在两种模式下通过 PROG_TEST_RUN 执行
  - 比较返回值 + map 状态
  - 不一致 → 保存触发程序 + 最小化
  - 验收：框架能运行，对纯计算程序 mismatch rate ≈ 0（sanity check）

- [ ] **T3.2** JIT 专用生成模板
  - `gen_long_jump.c` — 长跳转（接近 ±128/±32768 边界）、嵌套条件跳转
  - `gen_bpf2bpf_tailcall.c` — bpf2bpf call + tail call 组合（触发 trampoline/prologue 路径）
  - `gen_branch_stress.c` — 大量分支使 JIT 布局接近 edge case
  - 验收：生成的程序能覆盖到 JIT 编译路径（KCOV 可观测）

- [ ] **T3.3** Two-pass 一致性检测（进阶）
  - 构造使第一遍 flag 影响第二遍指令数的程序
  - 需要内核插桩或 bpftool 观察 JIT 产物长度
  - 与 CVE-2025-37893 的 off-by-one 模式对齐
  - 验收：文档化检测方法 + 至少一个 PoC 级模板

- [ ] **T3.4** 多架构支持（如果有交叉编译/多 VM 能力）
  - 至少覆盖 x86_64
  - 可选扩展：arm64, LoongArch（QEMU 模拟）
  - 验收：在两个架构上跑通差分测试

---

## Phase 4: Runtime/Helpers 并发专项（第 10-12 周）
> 目标：覆盖 helper/map API 输入空间 + 并发调度，发现内存安全与竞态 bug。
> 详细根因模式见 docs/runtime-targets.md

- [ ] **T4.1** 依赖链生成器 (`src/runtime/dep_chain_gen.c`)
  - 自动生成完整 syscall 序列：map_create → prog_load → attach → trigger
  - 支持多种 prog_type（至少 XDP + TRACEPOINT）
  - 支持 BPF_PROG_TEST_RUN 作为轻量触发方式
  - 验收：生成的序列能成功 attach + trigger（success rate > 50%）

- [ ] **T4.2** 并发竞态模板 (`src/runtime/race_templates.c`)
  - 模板 1: map_update vs map_freeze（对齐 CVE-2021-4001）
  - 模板 2: map_delete vs map_lookup（UAF 风险）
  - 模板 3: prog_load + link_detach 并发（引用计数）
  - 参数化：线程数、CPU 亲和性、插入延时、迭代次数
  - 验收：在 KCSAN 启用的内核上能触发 data race 报告

- [ ] **T4.3** Helper 边界参数遍历
  - 对关键 helper（bpf_map_*, bpf_ringbuf_*, bpf_probe_read, bpf_skb_*）
  - 系统枚举边界参数：0, -1, INT_MIN, INT_MAX, UINT_MAX, max_entries±1
  - 对齐 CVE-2021-3489（ringbuf reserve 未校验）和 CVE-2024-56614（signed/unsigned 比较）
  - 验收：覆盖到 ≥ 20 个不同 helper ID

- [ ] **T4.4** Runtime harness 主循环 (`src/runtime/runtime_harness.c`)
  - 整合 T4.1-T4.3
  - 启用 KASAN + KCSAN
  - 统计：attach/trigger 成功率、helper 覆盖率、KASAN/KCSAN 报告数
  - 验收：48 小时连续运行不崩溃（harness 本身），并产出统计报告

- [ ] **T4.5** 差分 oracle（可选，进阶）
  - 同一 eBPF 程序在不同内核版本/配置/hook 上比较 map 状态
  - 参考 BpfChecker 的差分框架
  - 验收：框架能运行 + 文档化方法

---

## 贯穿任务（所有阶段）

- [ ] **TC.1** 种子语料维护
  - 从 selftests/bpf 提取按 prog_type 分类的种子
  - 收集已知 CVE 的最小化 PoC（能获取的）
  - 为每个根因模式编写 micro-seed
  - 存放于 `seeds/{verifier,jit,runtime}/`

- [ ] **TC.2** 结果归档与可复现性
  - 每个发现的异常/violation 保存：触发程序字节码、verifier log、运行环境（内核版本/config）
  - 编写最小化 C repro
  - 存放于 `findings/`

- [ ] **TC.3** 文档维护
  - 各阶段结束时更新 CLAUDE.md 的"当前阶段"
  - 实验结果记录在 `docs/experiment-log.md`

---

## 里程碑总结

| 里程碑 | 时间 | 验收标准 |
|--------|------|----------|
| M1: 环境就绪 | 第 2 周末 | VM 跑通 selftests/bpf + 1 个已知 CVE 回归验证 |
| M2: Verifier fuzzer 可用 | 第 6 周末 | 持续运行 10k+ 迭代 + 至少 Layer 1 oracle 工作 |
| M3: JIT 差分可用 | 第 9 周末 | 解释器 vs JIT 差分框架运行 + 布局敏感模板就绪 |
| M4: Runtime fuzzer 可用 | 第 12 周末 | 并发模板 + 依赖链生成 + KASAN/KCSAN 集成 |
| 最终目标 | 第 12 周末 | ≥ 1 个可提交上游的 bug/regression test 或高质量 oracle 模块 |
