# JIT Fuzzing 目标与根因参考

## JIT 机制概要

eBPF JIT 把 BPF 字节码翻译为目标架构机器码。多架构后端（x86_64, arm64, s390, powerpc, LoongArch, RISC-V 等）意味着"同一 IR 语义 + 多套代码生成实现"，天然适合差分测试。

关键风险模式：
- **两遍（two-pass）生成**：第一遍估算大小/设置 flag，第二遍生成最终机器码。两遍之间假设不一致是高频 bug 源。
- **分支位移计算**：长跳转/短跳转选择、跳转目标地址计算错误可导致执行任意代码。
- **Trampoline/prologue/epilogue 布局**：尺寸估算与最终映像位置相关的 bug。

控制 JIT 开关：
```bash
echo 0 > /proc/sys/net/core/bpf_jit_enable   # 解释器模式
echo 1 > /proc/sys/net/core/bpf_jit_enable   # JIT 模式
```

## 核心测试策略：解释器 vs JIT 差分

同一字节码在解释器和 JIT 下语义应完全一致。
可观测差分信号：返回值、map 写入内容、helper 调用副作用。

```
输入: eBPF bytecode P + 输入上下文 (packet, map state)
├─→ [解释器执行] → {retval, map_state}_interp
└─→ [JIT 执行]    → {retval, map_state}_jit
比较: _interp == _jit ?
  YES → PASS
  NO  → MISMATCH → 保存 P + 最小化 + 归因
```

Scannell 的实践总结强调：仅循环调用 verifier 等待崩溃不够，需要完整流 "生成 → verifier → load → 触发 → oracle 判断"，且"BPF 程序结构化且有状态"，把输入当二进制 blob 会大量浪费在无效样例上。

## 高优先级根因模式

### 1. Branch Displacement 计算错误 (CVE-2021-29154, x86)
- **NVD 描述**: x86 BPF JIT 分支位移计算错误 → 内核态任意代码执行
- **生成策略**: 长跳转（接近 ±128/±32768 边界）、嵌套条件跳转、跳转到程序尾部
- **种子模板**: 多层 if-else 嵌套 + 不同大小的 basic block + 跳转距离遍历

### 2. Two-pass Codegen Off-by-one (CVE-2025-37893, LoongArch)
- **NVD 描述**: build_prologue() 第一遍 N 条指令、第二遍 N+1 → epilogue_offset off-by-one → 硬锁死
- **生成策略**: 构造使第一遍 flag 设置影响第二遍代码长度的程序（bpf2bpf + tail call 混合）
- **检测方法**: 需要插桩观察两遍生成的指令数是否一致

### 3. Trampoline Size 估算错误 (CVE-2025-38339, powerpc)
- **NVD 描述**: dummy pass 计算的 trampoline size 可能小于 arch_prepare_bpf_trampoline() 实际需要（指令数依赖最终映像位置）
- **生成策略**: 触发 trampoline 的场景（fentry/fexit attach），变化映像位置
- **检测方法**: buffer 规划不足 → KASAN 或锁死

### 4. 架构特定后端 (CVE-2021-20320, s390)
- **NVD 描述**: s390 JIT 缺陷可绕过 verifier → 机密性问题

## Oracle 设计

### 1. 解释器 vs JIT 输出差分（核心）
- 对纯计算程序最稳定
- 含 helper 的程序：限制 oracle 为"明确可观察副作用"（map 写入、返回值）

### 2. 控制流/布局一致性断言（进阶）
- 针对两遍编译：目标地址是否落在已分配 buffer
- epilogue/prologue 长度是否一致
- tailcall 相关路径是否满足预期
- 需要内核插桩或 bpftool 观察 JIT 产物

### 3. 形式化回归（Jitterbug/OSDI'20 风格）
- 对关键后端用符号约束证明 JIT 对 stepwise 规范的满足
- 作为 fuzzing 的上层"高保证 oracle"

## 指标
- mismatch_rate: 产生差异的测试比例
- unique_mismatch: 去重后的独立差异数
- jit_path_coverage: JIT 编译路径的 KCOV 覆盖（按 arch 目录聚合）
- two_pass_inconsistency_rate: 触发两遍生成长度不同的样例占比（需插桩）

## 种子来源
- BPF selftests 中可 JIT 的程序
- Jitterbug 论文的 bug 类别表提炼（ALU/JMP/MEM/CALL/TAIL_CALL 等）
- 针对 branch displacement 的 micro-seeds（长跳/边界跳/嵌套跳）
- tail call + bpf2bpf call 组合种子
- 针对 prologue/epilogue 布局的 micro-seeds
