# 论文参考索引

本文件记录项目中各组件参考了哪些论文的哪些技术。

## Oracle 设计

### State Embedding Oracle（已实现）
- **SEV (OSDI'24)** §3 State Embedding
  - 核心思想：将运行时具体状态嵌入程序，让 verifier 自检（§3.1 Proposition 3.1）
  - Folded variant：用 R9 累积所有状态，末尾单次 sink（§3.2）
  - Sink 选择：写只读寄存器 R10（`r10 = 0`）
  - Folding 函数设计：排除 DIV 和一元运算，只 fold 非零寄存器（§3.2）
  - 完整性 bug 检测：嵌入程序被非 sink 原因拒绝→completeness bug（§4.5）

### Log Introspection Oracle（已实现）
- **Buzzer** (Google) VerifierLogParser strategy
  - 在关键点通过 map 写入实际寄存器值，与 verifier log 声明范围比较
  - 参考：https://github.com/google/buzzer/blob/main/docs/architecture/architecture.md
- **Scannell eBPF Fuzzing 实践**
  - Header/Body/Footer 三段式程序结构
  - 80% ALU / 20% branch 的操作分布
  - 参考：https://scannell.io/posts/ebpf-fuzzing/

### 5 域同时检查
- **Agni (CAV'23)** §4 Eq.2, Eq.4
  - 对每条指令后的寄存器值同时验证 u64/u32/s64/s32/tnum 五个域的成员关系
  - 关键发现：bug 可能只在一个域表现为 violation（§5.2）
  - `reg_bounds_sync()` 是防御机制也是隐藏机制（§5.1）

### tnum 成员检查
- **tnum (CGO'22)** §3 Definition 3.1
  - 具体化函数 γ((v,m)) = { c ∈ Z_n | c & ~m = v }
  - 成员检查：`actual & ~mask == value`（单条位运算）
  - Well-formedness 不变量：`value & mask == 0`
  - tnum_mul 只在 8-bit 宽度验证过 soundness（§5.2）

### Well-formedness 检查（已实现）
- **tnum (CGO'22)** §3 — tnum invariant: `(value & mask) == 0`
- **内核 reg_bounds_sync()** — 交叉域一致性：
  - Range ordering: min <= max for all 4 domains
  - tnum-range consistency: `umin >= tnum_value`, `umax <= tnum_value|mask`
  - Signed/unsigned cross-check: when smin >= 0, umin/umax should match
  - 32-bit tnum consistency: same checks on lower 32 bits

## 程序生成

### 短程序生成器
- **Agni (CAV'23)** §5.3
  - 97% 的 soundness violation 可用 1-3 条指令触发
  - Branch→ALU 序列是最富产的 bug 来源（§5.2 Table 3）
  - 64-bit jump 和 32/64-bit bitwise 是违反最多的操作类别

### 寄存器限制策略
- **BpfChecker (CCS'24)** §4.2
  - Arithmetic-oriented 模式限制可用寄存器到总数的一半
  - 增加单寄存器操作密度，模拟 CVE-2021-31440 等真实 bug 模式

### Error-guided mutation
- **BpfChecker (CCS'24)** §4.3 Semantic IR Corrector
  - 解析 verifier 拒绝消息定位出错指令（PC + error type）
  - 三类 mutator：MemoryError / DivisionError / Default
  - 只变异出错指令，而非重新生成

### 约束提取
- **BRF (FSE'24)** §3.2
  - 标注 verifier 中所有 226+ 语义错误消息
  - 迭代式约束添加：运行 fuzzer→观察高频拒绝→添加约束
  - 源码级生成→97.6% accept rate（vs syzkaller 19.5%）

## 差分测试

### JIT Differential Testing（已实现：harden mode）
- **BpfChecker (CCS'24)** §3.2
  - 同一程序在 interpreter 和 JIT 模式执行，比较完整运行时状态
  - 状态模型：S_E = (Stack, Heap, Registers, E_verifier, E_exec)
  - Step-wise capture：每条指令后捕获状态（JIT 用 trampoline）
- **Jitterbug (OSDI'20)** §3 Semantics model
  - Interpreter 作为参考实现（reference oracle）
  - 形式化验证 JIT 后端正确性：JIT(P) ≡ Interp(P)
- **实现说明**
  - WSL2 内核 CONFIG_BPF_JIT_ALWAYS_ON=y，无法切换 interpreter/JIT
  - 当前实现：bpf_jit_harden=0 vs bpf_jit_harden=2（constant blinding）差分
  - 在自定义内核(CONFIG_BPF_JIT_ALWAYS_ON=n)上可扩展为 interpreter vs JIT

## Verifier 根因模式

### ALU32 Bitwise Bounds
- **Agni (CAV'23)** §5.2 Table 3
  - AND/OR/XOR（32 和 64-bit）是 soundness violation 最多的操作
  - 对应 CVE-2021-3490

### 32/64-bit 同步
- **Agni (CAV'23)** §5.1
  - 5 个域的非模块化组合是根本架构弱点
  - 一个域的抽象输出作为另一个域的 reduction 输入时可能导致 unsound
  - 对应 CVE-2020-8835, CVE-2020-27194

### State Pruning
- **SEV (OSDI'24)** §4.3 Figure 5b
  - 发现 CFG back-edge detection 和 state pruning 中的 logic bug
  - 对应 CVE-2023-2163

### tnum/条件精化
- **SEV (OSDI'24)** §4.3 Figure 6
  - equality comparison with non-overlapping tnum ranges
  - verifier 错误地将两个操作数赋值为 -4
  - 对应 CVE-2024-41003 模式

## SpecCheck/Veritas 参考（未来方向）
- **SpecCheck (SOSP'25)**
  - §3 五个安全属性：SP1 控制流/SP2 内存/SP3 资源/SP4 VM 完整性/SP5 数据保密
  - §4 浅嵌入算法：eBPF→Dafny 的逐指令映射
  - §5 State sampling：kernel patch dump verifier state every N insns
  - 代码：https://github.com/rs3lab/veritas
  - 规格量：~2000 行 Dafny，平均每指令 3.6 前置条件 + 3.7 后置条件
