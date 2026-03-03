# Verifier Fuzzing 目标与根因参考

## Verifier 机制概要

Verifier 通过 `struct bpf_reg_state` 统一跟踪寄存器的类型（SCALAR_VALUE / 指针类型 / NOT_INIT）与范围。对于可变偏移（含 SCALAR_VALUE），跟踪的知识包括：
- 无符号 min/max（umin_value, umax_value）
- 有符号 min/max（smin_value, smax_value）
- 32-bit 子寄存器的 u32_min/u32_max, s32_min/s32_max
- tnum（mask/value）：位级不确定性

这些域可组合推理（如 `<8` + `s>4` → 也满足 `>4` 与 `s<8`），但组合复杂度是 bug 的根源。

State pruning：verifier 对每个指令位置缓存已验证状态，新分支如果被历史状态"包含"则跳过。核心判定在 `regsafe()` / `states_equal()`，同时用 liveness 跟踪提高等价机会。

## 高优先级根因模式

### 1. ALU32 Bitwise Bounds Tracking (CVE-2021-3490)
- **NVD 描述**: ALU32 AND/OR/XOR 的 32-bit bounds tracking 未正确更新
- **影响**: OOB 读写 → 任意代码执行
- **生成策略**: 构造 BPF_ALU (非 BPF_ALU64) + BPF_AND/OR/XOR 序列，使 32-bit 子寄存器边界与 64-bit 边界产生不一致，后接内存访问
- **verifier 热点**: `adjust_reg_min_max_vals()` 中 ALU32 bitwise 分支

### 2. 32-bit Subreg Bounds 同步 (CVE-2020-8835)
- **NVD 描述**: Verifier 未正确限制 32-bit 操作的寄存器边界 → OOB 读写
- **生成策略**: BPF_ALU (32-bit) 设窄边界 → BPF_ALU64 读取宽值 → 用作偏移访问 map/栈
- **verifier 热点**: `coerce_reg_to_size()`, `__reg_bound_offset()`

### 3. scalar32_min_max_or 与 64-bit 值 (CVE-2020-27194)
- **NVD 描述**: scalar32_min_max_or 在使用 64-bit 值时 mishandles bounds tracking
- **生成策略**: 构造 scalar OR 操作使 32-bit 和 64-bit 路径产生不同推理结果

### 4. *_OR_NULL 指针算术 (CVE-2022-23222)
- **NVD 描述**: 对某些 OR_NULL 指针类型允许指针算术 → 提权
- **生成策略**: bpf_map_lookup_elem 返回 PTR_TO_MAP_VALUE_OR_NULL → 在 NULL 检查的不同分支上做 ptr arithmetic
- **verifier 热点**: 指针类型检查逻辑

### 5. fake_reg / tnum var_off 精化 (CVE-2024-41003)
- **NVD 描述**: verifier 分析分支时构造 fake register 与常量求 var_off 交集，在 `regs_refine_cond_op()` 中精化导致范围腐化
- **生成策略**: 通过位运算序列制造 tnum 已知位与区间边界之间的矛盾，特别关注条件分支后的精化路径
- **verifier 热点**: `regs_refine_cond_op()`, `tnum_intersect()`

### 6. State Pruning Unsound (CVE-2023-2163)
- **NVD 描述**: Incorrect verifier pruning → 任意内核读写、提权、容器逃逸
- **Buzzer 确认**: Google 官方博客确认为 Buzzer 发现的首个问题，根因是分支剪枝逻辑
- **生成策略**: 多层嵌套条件分支 + 各分支中寄存器值域微妙不同（表面等价但深层约束不同）+ 汇合点后的内存操作
- **verifier 热点**: `is_state_visited()`, `clean_live_states()`, `regsafe()`

### 7. Sign Extension 语义 (CVE-2017-16995)
- **NVD 描述**: check_alu_op 涉及符号扩展错误 → 内存破坏
- **生成策略**: BPF_MOV negative imm → sign-extending op → 用作地址/偏移

## Oracle 实现指南

### Layer 1: Log Introspection（最易实现，参考 Buzzer VerifierLogParser）
```
1. 生成程序 P，在关键指令后插入"map[key] = Rn"（通过 helper 写入实际寄存器值）
2. bpf(PROG_LOAD, P) → 捕获 verifier log → 解析各程序点的声明范围
3. bpf(PROG_TEST_RUN, P) → 读取 map → 获得实际运行时寄存器值
4. 对比：actual_value ∈ [declared_min, declared_max] ?
5. 如果 actual_value 超出声明范围 → verifier soundness bug 候选
```

### Layer 2: State Embedding（参考 SEV/OSDI'24）
```
1. 生成并加载程序 P（verifier accepts）
2. 执行 P，采样各程序点的具体寄存器状态 S = {(insn_idx, reg_values)}
3. 合成 P'：在程序点 i 插入检查：
   if (Rn < concrete_min || Rn > concrete_max) { trigger_sink(); }
   其中 concrete_min/max 来自采样
4. 如果 verifier 接受 P' 但 sink 被触发 → 说明 verifier 的抽象状态未包含该具体状态 → bug
```

### Layer 3: Spec-based SMT（参考 SpecCheck/Veritas，高难度）
```
1. 将 eBPF 指令语义编码为 SMT 公式（可参考 RFC 9669 作为 ISA 规格基线）
2. 将 verifier 的判定（accept/reject + 声明的范围）编码为约束
3. 用 Z3 检查：verifier 判定是否与规格一致？
4. 不一致 → 生成反例程序
```

## 种子来源
- `tools/testing/selftests/bpf/verifier/` 中的回归测试
- CVE PoC（CVE-2020-8835, CVE-2021-3490, CVE-2023-2163 有公开分析）
- Buzzer 仓库中的 strategy 样例
