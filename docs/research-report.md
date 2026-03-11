# eBPF Verifier Fuzzing 调研报告

## 一、研究背景

eBPF 允许用户向内核注入字节码程序。内核通过 Verifier（静态验证器）保证这些程序的安全性——追踪每个寄存器的类型和值范围，拒绝任何可能越界访问、空指针解引用或无限循环的程序。

Verifier 是 eBPF 安全模型的唯一屏障。一旦 Verifier 判断失误（声称安全但实际不安全），攻击者可以利用"不可能出现的值"绕过后续检查，实现内核态任意读写，进而提权或容器逃逸。近年来此类 CVE 频发（CVE-2021-3490、CVE-2023-2163 等），核心根因均为 Verifier 的 **soundness bug**（抽象状态未能正确覆盖所有具体状态）。

本研究目标：**自动化发现 Verifier 的 correctness bug，而非仅仅是 crash。**

针对这一目标，核心挑战可以归结为两个问题：

- **问题一：如何生成/变异出能触发 Verifier 深层逻辑的 eBPF 程序？**
- **问题二：如何判定一个不会 crash 的程序是否暴露了 Verifier 的 bug？**

---

## 二、问题一：生成与变异

### 2.1 生成策略

现有工作采用多种思路，可大致按"生成抽象层级"和"约束来源"分类：

| 方法 | 代表工作 | 核心思路 | 优点 | 缺点 |
|------|----------|----------|------|------|
| 系统调用级随机 | syzkaller | 随机 bpf() syscall 参数 | 探索空间大 | accept rate 极低（~19.5%），程序过于简单 |
| 结构化随机 + 覆盖率变异 | Buzzer (Google) | Header/Body/Footer 结构，KCOV 引导 INSERT/REPLACE 变异 | accept rate 高，可持续深入探索 | Oracle 依赖 log 解析 |
| 规则约束源码级生成 | BRF (FSE'24) | 从 Verifier 源码提取 226 条语义规则约束生成，在 C 源码层编写后 LLVM 编译为字节码 | 语义正确性由编译器保证（98% accept rate）；还生成配套 syscall 序列以触发 Runtime | 目标是 Runtime（JIT/Helper/Map），非 Verifier；Oracle 为 crash/sanitizer |
| 形式化验证 + 程序合成 | Agni (CAV'23) | 从 Verifier C 源码自动提取抽象算子 → SMT 公式，验证 soundness 规范；unsound 时用 differential synthesis 自动生成反例程序 | 数学保证，发现 27 个 bug；97% 反例 ≤ 3 条指令 | 仅验证单条指令的抽象算子 soundness，不覆盖多指令交互、state pruning 等 |

Buzzer 的 Header/Body/Footer 结构是当前最被广泛采用的实践方案：Header 初始化寄存器，Body 提供随机性，Footer 保证合法退出。

**关于指令覆盖的层次**：

- 基础：ALU64/ALU32 算术与位运算、MOV、JMP/JMP32 条件跳转
- 进阶：栈读写（LDX/STX）、多种内存宽度（B/H/W/DW，触发 `coerce_reg_to_size()`）
- 深层：Map 操作（`map_lookup_elem` 获得 PTR_TO_MAP_VALUE，通过指针读写 map）、Helper 调用引入运行时未知标量、CTX（`__sk_buff`）字段访问、原子操作（XADD/XCHG/CMPXCHG）、BPF-to-BPF 子函数调用

越深层的指令类型越能触及 Verifier 中更复杂的检查路径（`check_mem_access()`、`sanitize_ptr_alu()`、`check_atomic()` 等），但也更容易被拒绝。

### 2.2 变异策略

**核心发现：变异算子只需要 INSERT 和 REPLACE。**

这是参考 Google Buzzer 的实践经验得出的结论。定义了 11 种变异算子，但实际只启用两种，权重各 50%：

```
INSERT (50%)  — 在 body 随机位置插入一条随机指令
REPLACE (50%) — 将 body 中一条随机指令替换为新的随机指令
```

其余算子（DELETE、SPLICE、SWAP、IMM_FLIP 等）权重为 0。

**为什么不用破坏性变异？**

DELETE、SWAP 等算子会破坏程序的控制流和数据依赖关系。虽然理论上可以通过 repair 修复，但：

1. **修复成本高于收益**：一次 DELETE 可能导致跳转目标失效、寄存器生命周期断裂、栈槽未初始化等多种连锁问题。repair 函数需要重建寄存器活性分析、重新补丁所有跳转偏移、修复除零和栈偏移——但即使做了这些修复，程序的"语义骨架"已经被破坏，不太可能恢复到有意义的状态。
2. **INSERT/REPLACE 保持了程序的稳定性**：INSERT 只是在现有指令序列中插入新指令，原有的数据流和控制流关系基本保留。REPLACE 只影响单点。两者都能通过简单的 repair（未初始化寄存器替换、除零修复、跳转偏移重补丁）恢复到可接受状态。
3. **经验验证**：Buzzer 的论文和实践均表明 INSERT+REPLACE 策略在 eBPF fuzzing 场景下的 accept rate 和 bug 发现效率最优。

### 2.3 覆盖率引导 + 修复

变异循环采用 Buzzer 的两阶段策略：

- **Phase 1（前 5%）**：全随机生成填充种子语料库
- **Phase 2（后 95%）**：从语料库中选取高价值条目进行变异

覆盖率通过 KCOV 收集 Verifier 处理 `bpf_prog_load()` 时的内核代码路径 PC。新增覆盖的程序进入语料库。

每次变异后执行 `repair_program()` + `repatch_jumps()` 流水线：

```
变异 (1-3 次 INSERT/REPLACE)
  → repair: 修复未初始化寄存器、除零、栈偏移、Helper ID、原子操作合法性
  → repatch: 重新分配所有条件跳转的前向偏移
```

---

## 三、问题二：Oracle 设计

### 3.1 核心困难

传统 fuzzer 依赖 crash 信号。但 Verifier 的 soundness bug 通常**不会导致 crash**——Verifier 说程序安全，程序正常执行，只是它能做的事情超出了 Verifier 声称的范围。需要 Oracle 回答：

> **Verifier 的静态分析结论与程序的实际运行行为是否一致？**

这是 eBPF Verifier fuzzing 区别于普通内核 fuzzing 的核心难点。下面先综述现有工作的 Oracle 方法，再介绍本项目的设计。

### 3.2 现有工作的 Oracle 方法

#### 方法一：Crash / Sanitizer（syzkaller, BRF）

最基础的 Oracle：程序加载后执行，观察内核是否 crash 或触发 KASAN/KMSAN/KCSAN。

- **优点**：通用，无需理解 Verifier 语义
- **致命局限**：**无法检测 correctness bug**。Verifier 说安全、程序正常运行、但实际值超出声称范围——这类 bug 不会触发任何 sanitizer。这恰恰是最危险的 bug 类型（可被利用于提权/容器逃逸）

#### 方法二：Verifier Log Introspection（Buzzer, Google）

解析 Verifier 的 verbose log（`BPF_LOG_LEVEL2`），提取每条指令验证后的寄存器范围声明，与运行时实际值比较。

```
Verifier log:  "R1=scalar(umin=0,umax=255)"
Runtime:       R1 实际值 = 300
→ 300 ∉ [0,255] → SOUNDNESS BUG
```

Buzzer 的做法：
1. 生成程序 P，提交给 Verifier 并开启 verbose log
2. 解析 log 中所有寄存器的 `umin/umax/smin/smax` 声明
3. 构造 probe 程序：在目标指令后截断，将目标寄存器移入 R0 并 exit
4. 通过 `BPF_PROG_TEST_RUN` 获取 retval（即运行时值），与声称范围比较

- **优点**：直接验证 Verifier 的静态声明是否正确
- **局限**：**强依赖 log 格式**。Verifier log 的格式在不同内核版本之间频繁变化（字段名、打印格式、缩进等），log parser 维护成本高且跨版本脆弱

#### 方法三：State Embedding — 让 Verifier 自我检验（SEV, OSDI'24）

SEV 的核心洞察：**不需要解析 log，可以让 Verifier 自己暴露追踪错误**。

方法：
1. 执行原始程序 P，通过 kernel tracer 捕获每个基本块入口处所有寄存器的具体值
2. 在 P 的出口处嵌入"折叠块"：将所有寄存器的值通过 XOR+ADD 混合到一个累加器 R9 中
3. 嵌入"sink"：`if R9 == expected then r10 = 0`（写只读寄存器，非法操作）
4. 将嵌入后的程序 P' 提交给 Verifier

判定逻辑：
- Verifier **正确追踪**了寄存器 → 知道 R9 的范围包含 expected → sink 可达 → **拒绝**（正确行为）
- Verifier **追踪出错**（范围不包含实际值）→ 认为 `R9 != expected` 恒真 → sink 不可达 → **接受**（暴露 soundness bug）

关键性质：
- **Verifier 不需要精确追踪**。只需保证 over-approximation（范围包含实际值），这正是 soundness 的定义
- 如果 Verifier 追踪正确但范围很宽，它会认为 expected 在范围内 → sink 可达 → 拒绝。**宽范围不会导致误报**

SEV 发现了 15 个 Verifier logic bug，其中 2 个可被利用实现特权提升。

- **优点**：不依赖 log 解析，零误报，检测"范围偏了但不矛盾"的 subtle bug
- **局限**：需要 kernel tracer 捕获寄存器值；**循环程序无效**（Verifier 对循环变量做 widening，范围极宽，sink 总是被认为可达，无法区分正确与否）

#### 方法四：跨运行时差分测试（BpfChecker, CCS'24）

BpfChecker 的核心思路：同一 eBPF 程序在**多个独立实现的运行时**上执行，比较执行结果。

目标运行时：
- Linux 内核 eBPF（参考实现）
- Solana rBPF（Rust 实现，用于区块链智能合约）
- Windows eBPF for Windows（微软实现）

方法：
1. 设计轻量级 eBPF IR 用于程序生成
2. 错误消息引导变异（error message-guided mutation）：解析各运行时的拒绝原因，针对性修正
3. 比较各运行时的**执行后中间状态**（寄存器、内存），不一致即为 bug

BpfChecker 发现了 28 个实现缺陷，包括 2 个 CVE，获 $800K 漏洞赏金。

- **优点**：不需要 specification，实现间互相验证
- **局限**：**主要检测实现差异（JIT/Runtime 层面），非 Verifier soundness bug**。各运行时的 Verifier 实现差异巨大，无法直接对比 Verifier 行为。且需要维护多平台执行环境

#### 方法五：Specification-based SMT Oracle（SpecCheck/Veritas, SOSP'25）

SpecCheck 将 Oracle 问题转化为**形式化验证**问题：

1. **编写规范（Specification）**：将 eBPF 指令的精确语义和安全性质编码为形式化规范
   - 指令语义：每条 ALU/MEM/JMP 指令的精确位级语义
   - 动态类型系统：Verifier 内部的类型和状态转换规则
   - 5 条安全性质：包括"抽象状态必须 over-approximate 具体状态"
2. **SMT 求解**：给定一个 eBPF 程序，用 SMT solver 检查 Verifier 的行为是否满足规范

SpecCheck 将 bug 归纳为 4 类根因：
- **RC1: 不精确抽象**——算术/逻辑运算后的范围更新过宽或过窄
- **RC2: 不一致的安全规则**——不同代码路径对同一操作的安全判断不一致
- **RC3: 错误实现**——代码逻辑与设计意图不符
- **RC4: 错误优化**——为性能而引入的快捷路径破坏了正确性

发现 15 个 bug，包括可实现特权提升和信息泄露的漏洞。

- **优点**：数学保证完备性，能发现所有规范覆盖范围内的 bug；根因分类有助于系统性理解
- **局限**：**规范编写成本极高**，需要领域专家手工编写 eBPF ISA + Verifier 行为的完整形式化规范

#### 方法六：形式化验证（Agni, CAV'23）

Agni 不是 fuzzer，而是形式化验证工具。它直接验证 Verifier 中每个**抽象算子**（如 `tnum_add`、`scalar_min_max_and`）的 soundness：

1. 从 Verifier 的 C 源码自动提取抽象算子 → SMT 公式
2. 用 SMT solver 检查：对于所有可能的输入，抽象算子的输出是否 over-approximate 了具体语义
3. 如果不满足 soundness，用 **differential synthesis** 自动生成最小反例

发现 27 个 bug（跨 kernel 4.14—5.19），97% 的反例 ≤ 3 条指令。

- **优点**：数学保证，自动化程度高
- **局限**：**仅验证单条指令的抽象算子**，不覆盖多指令交互、state pruning、条件分支精化等复杂场景

### 3.3 Oracle 方法总结

| 方法 | 代表工作 | 核心思路 | 能否检测 correctness bug | 主要局限 |
|------|----------|----------|--------------------------|----------|
| Crash/Sanitizer | syzkaller, BRF | 观察 crash | 不能 | 仅检测内存安全问题 |
| Log Introspection | Buzzer | 解析 Verifier log，比较声称范围与运行时值 | **能** | 强依赖 log 格式，跨版本脆弱 |
| State Embedding | SEV | 嵌入 sink，让 Verifier 自我检验 | **能** | 循环程序无效，需 kernel tracer |
| 跨运行时差分 | BpfChecker | 多运行时执行结果比较 | 能（实现差异） | 主要检测 JIT/Runtime bug，非 Verifier |
| Spec-based SMT | SpecCheck | 形式化规范 + SMT 验证 | **能** | 规范编写成本极高 |
| 形式化验证 | Agni | 抽象算子 → SMT soundness 证明 | **能** | 仅单指令算子，不覆盖多指令交互 |

核心观察：
- **检测 correctness bug 的关键在于获取 Verifier 的内部状态**——无论是通过 log 解析（Buzzer）、状态嵌入（SEV）、还是形式化规范（SpecCheck/Agni）
- **没有单一方法能覆盖所有 bug 类型**——Log Introspection 依赖 log 格式，State Embedding 对循环无效，形式化方法不覆盖多指令交互

### 3.4 多层组合的思路

从上述方法可以看到，没有单一 Oracle 能覆盖所有 bug 类型。一个自然的思路是将它们分层组合，按开销从低到高依次应用：

| 层次 | 方法 | 来源 | 检测能力 | 开销 |
|------|------|------|----------|------|
| L0 | WF 检查（域间一致性） | Verifier log 静态分析 | 自相矛盾的范围 | 极低 |
| L1 | Value Probe（运行时比对） | Buzzer 思路 | WF 异常对应的真实 bug | 中（需执行 + log 解析） |
| L2 | State Embedding | SEV (OSDI'24) | 范围偏移但不矛盾的 subtle bug | 中（需执行 + 重新提交） |
| L3 | JIT 差分测试 | BpfChecker 思路 | JIT 编译错误 | 中 |
| L4 | Sanitizer 兜底 | 通用 | 内存安全问题 | 低（被动） |

各层覆盖不同场景：

| 场景 | L0 WF | L1 Probe | L2 Embedding | L3 JIT |
|------|-------|----------|--------------|--------|
| 范围倒置（u32_min > u32_max） | ✓ | ✓ | ✓ | — |
| 范围偏移但不矛盾 | ✗ | ✗(不触发) | ✓ | — |
| 循环中的 widening 后异常 | ✓ | ✓ | ✗(范围太宽) | — |
| JIT 编译错误 | — | — | — | ✓ |

这些方法本身都来自已有工作，组合它们的价值在于互补覆盖——每一层弥补其他层的盲区。

---

## 四、关键心得

### 4.1 变异策略：少即是多

变异算子只需要 INSERT 和 REPLACE。破坏性变异（DELETE/SWAP/SPLICE）在理论上增加了探索多样性，但在 eBPF 场景中：
- 程序的语义高度依赖指令顺序和寄存器依赖链
- 破坏后的修复是一个自身就很困难的程序分析问题
- 简单的增/替换 + 轻量级 repair 已经足以在覆盖率引导下探索到足够深的 Verifier 路径

### 4.2 Verifier Fuzzing 与传统 Fuzzing 的根本区别

传统 fuzzing（无论是 fuzzing 解析器、库、还是内核模块）的目标是找**代码本身的 bug**：crash、内存越界、未初始化读等。代码覆盖率是一个好的引导信号，因为覆盖更多代码路径就意味着更多触发 bug 的机会。

**Verifier fuzzing 的目标根本不同。** 我们不是在找 Verifier 代码的 crash 或内存错误——Verifier 的代码可以完美执行，没有任何异常。我们要找的是：**Verifier 对寄存器范围的判断是否正确**。具体来说，是 Verifier 声称的范围 `[umin, umax]` 是否真的包含了程序运行时的实际值。

这带来一个根本性的问题：**即使覆盖了 Verifier 100% 的代码路径，也不能说明什么。**

举例：Verifier 中 `adjust_reg_min_max_vals()` 处理 ALU_ADD 时，代码路径是固定的——读取两个操作数的范围，计算结果范围，更新。代码覆盖率告诉你"这行代码执行了"，但无法告诉你"这次计算得到的范围 `[0, 510]` 是否正确包含了实际值 `512`"。

这正是 Oracle 设计如此关键的原因——Oracle 不是锦上添花，而是 Verifier fuzzing 能否发现 correctness bug 的决定性因素。

### 4.3 开放问题：能否让寄存器状态引导变异？

上一节论证了"覆盖率不够，需要 Oracle"。但这引出一个自然的追问：**既然我们知道真正重要的是寄存器状态，能不能用它来引导变异，而不仅仅用于 Oracle 检测？**

**现状：所有现有工作都没有做到这一点。**

| 工作 | 变异引导信号 | 寄存器实际值的用途 |
|------|-------------|-------------------|
| Buzzer | KCOV 代码覆盖率 | 仅用于 Oracle（log 比对） |
| SEV | KCOV 代码覆盖率 | 仅用于 Oracle（构造 embedding） |
| BRF | KCOV 代码覆盖率 | 不使用 |
| BpfChecker | 错误消息引导修复 | 仅用于 Oracle（跨运行时比对） |
| SpecCheck | SMT 约束求解 | 不使用（纯静态） |

所有人都把寄存器实际值用在了 Oracle 端（判定 bug），没有人把它用在变异端（引导生成更好的程序）。变异引导仍然是传统的代码覆盖率。

**直接用运行时寄存器值引导变异为什么困难？**

核心问题是**因果关系是反的**：变异操作的是指令序列（输入），寄存器值是执行后的结果（输出）。改一条 `add r1, 3` 变成 `add r1, 5`，对最终 R1 值的影响取决于前面所有指令的累积效果——这本质上是程序合成问题。即使拿到了值，也没有清晰的信号告诉你"该往哪个方向变异"。

**但有一个可行的中间方案：Verifier 抽象状态覆盖。**

思路的转变：不直接追踪运行时寄存器值（太难引导变异），而是追踪 **Verifier 在关键决策点产生的抽象状态类别**——作为代码覆盖率的补充信号。

当前 KCOV 告诉我们"Verifier 执行了哪行代码"。但同一行代码可以处理完全不同的抽象状态：

```
传统 KCOV 覆盖率:
  程序 A → adjust_reg_min_max_vals() 被执行 → 已覆盖，不入库
  程序 B → adjust_reg_min_max_vals() 被执行 → 已覆盖，不入库

抽象状态覆盖:
  程序 A → ADD R1,R2 后 R1=[0,255]，窄范围，无符号交叉    → 状态类 0x3a → 已见
  程序 B → ADD R1,R2 后 R1=[-128,127]，窄范围，跨越有符号零 → 状态类 0xf0 → 新! → 入库
```

程序 B 虽然走了相同的代码路径，但产生了一个新的状态类别——跨零的窄范围。这个状态更可能在后续的符号/无符号转换中暴露 soundness bug（如 CVE-2021-3490、CVE-2020-8835）。

**实现方式**：在 Verifier 的关键函数（`adjust_reg_min_max_vals` 出口、`regs_refine_cond_op` 后）插桩，对寄存器的抽象状态做**分桶 hash**：

```c
// 对寄存器范围分桶——不 hash 精确值（否则每个程序都"新"），而是 hash 状态类别
static uint8_t bucket_range(uint64_t umin, uint64_t umax) {
    uint64_t width = umax - umin;
    if (width == 0)                  return 0;  // 精确值 — Verifier 完全确定
    if (width < 0x100)               return 1;  // 字节级窄范围
    if (width < 0x10000)             return 2;  // 16-bit 范围
    if (width < 0x100000000ULL)      return 3;  // 32-bit 范围
    return 4;                                    // 接近全范围（widening 后常见）
}

static uint8_t sign_features(int64_t smin, int64_t smax, uint64_t umax) {
    uint8_t f = 0;
    if (smin < 0 && smax >= 0)  f |= 1;  // 跨越有符号零 — 符号转换危险区
    if (umax > 0xFFFFFFFF)       f |= 2;  // 超出 32-bit — 32/64 同步 bug 高发区
    return f;
}

// 在 adjust_reg_min_max_vals() 出口调用
uint64_t h = opcode;
h = h * GOLDEN_RATIO + dst_reg;
h ^= (bucket_range(dst->umin, dst->umax) << 16)
   | (sign_features(dst->smin, dst->smax, dst->umax) << 12)
   | (bucket_range(dst->u32_min, dst->u32_max) << 8);
// 写入共享 bitmap，fuzzer 检查是否有新状态类
state_cov_bitmap[h % BITMAP_SIZE / 8] |= (1 << (h % 8));
```

分桶的关键：**"跨零 + 窄范围"是最危险的组合**——历史 CVE 表明，当寄存器值恰好落在有符号/无符号、32/64-bit 边界附近时，Verifier 的范围计算最容易出错。状态覆盖能自动引导 fuzzer 优先探索这些危险区域。

插桩方式可以是内核 patch（在 `verifier.c` 关键函数中加几行写共享页面）或 kprobe（不改内核，但有性能开销）。

**这个方向的意义：**

这不仅适用于 BPF Verifier——任何**语义分析器**都有同样的问题：编译器优化器（miscompilation）、类型检查器（unsoundness）、静态分析工具（false negative）。这些工具的共同特点是：**bug 不在代码执行本身，而在代码得出的语义结论**。代码覆盖率对此天然盲目，状态覆盖才是匹配的反馈信号。

但 BPF Verifier 是这个想法特别适合落地的目标，因为：
1. **状态结构明确**——5 个数值域 × 10 个寄存器，不需要猜"该 hash 什么变量"
2. **正确性标准精确**——over-approximation，数学定义清晰
3. **可检验**——执行程序就能拿到实际值，Oracle 可以直接判定

据我们了解，**现有工作中没有人将 Verifier 的抽象状态作为覆盖率信号**。这可能是一个值得探索的研究方向——在代码覆盖率饱和后，通过状态覆盖继续有效引导变异深入 Verifier 的状态空间。

### 4.4 思路二：域间撕裂度作为变异信号

Verifier 对同一个寄存器同时维护多套互相重叠的抽象域：64-bit 范围（`smin/umax`）、32-bit 范围（`s32_min/u32_max`）、按位已知状态（`var_off`/tnum）。大量历史 CVE 的根因正是**这些域之间的同步失败**——32-bit 推导和 64-bit 推导脱节（CVE-2020-8835），或边界推导与 tnum 产生矛盾（CVE-2021-3490）。

一个自然的想法是：度量同一寄存器的不同域之间的**撕裂程度**，作为变异引导信号。例如，如果一次变异让 32-bit 域认为 R1 是精确值 `[42, 42]`，但 64-bit 域认为 R1 范围是 `[0, 2^64-1]`，这种巨大的域间分歧可能意味着 `reg_bounds_sync()` 存在遗漏。

Layer 0（WF 检查）已经在做这件事的**二值版本**——检测域间是否存在逻辑矛盾。将其扩展为**连续度量**（撕裂度多大），用作变异引导信号而非仅作 Oracle 判定，是一个值得尝试的方向。

但需要注意：Verifier 在正常操作中本来就有域间分歧。任何 ALU32 操作后，32-bit 范围更新而 64-bit 范围暂未同步，直到 `reg_bounds_sync()` 被调用。这是设计行为，不是 bug。如何区分"正常的同步时序差"和"异常的同步遗漏"，是这个信号落地的主要挑战。

### 4.5 思路三：等值断言注入

State Embedding（Layer 2）有一个实际瓶颈：**它只在 Verifier 精确追踪但追踪错误时才能检测到 bug**。

```
Verifier 范围很宽 [0, U64_MAX] → fold 的 expected 值一定在范围内
                               → sink 总是可达 → Verifier 总是拒绝
                               → State Embedding 无法区分正确与错误（无效）

Verifier 范围精确但正确       → State Embedding 判定 SOUND（正确工作）
Verifier 范围精确但错误       → State Embedding 判定 SOUNDNESS_BUG（检测到 bug）
```

这引出一个问题：是否应该引导变异让 Verifier 保持精确追踪？初看这似乎等价于"提高 accept rate"或"生成更简单的程序"——但实际上**精度和 accept rate 是不同的维度**：

```
// 程序 A：接受，精度为零
r1 = bpf_get_prandom_u32()     // r1 = [0, U64_MAX]
r0 = 0; exit

// 程序 B：接受，精度满，但太简单
r1 = 42
r1 += 3                         // r1 = [45, 45]
r0 = 0; exit

// 程序 C：接受，精度通过条件恢复，且有复杂追踪逻辑参与
r1 = bpf_get_prandom_u32()     // r1 = [0, U64_MAX]
if r1 > 100 goto exit           // regs_refine_cond_op() 精化 → r1 = [0, 100]
r1 &= 0xff                      // Verifier 需要精确计算 AND 后的范围
r0 = 0; exit
```

三个程序 accept rate 都是 100%，但：

| | accept rate | 精度 | Oracle 有效性 | bug 发现潜力 |
|--|------------|------|-------------|------------|
| A: 全未知标量 | 高 | 低 | 低 | 低（Oracle 无法工作） |
| B: 纯常量 | 高 | 高 | 高 | 低（太简单，无复杂追踪） |
| C: 未知值 + 条件精化 + 运算 | 高 | 中-高 | 高 | **高** |

程序 C 才是甜蜜点：**复杂到足以触发 Verifier 的深层追踪逻辑，但精度高到足以让 Oracle 检测到追踪错误**。

一个更精准的做法是**等值断言注入**：执行程序拿到某个寄存器 Rk 在某个位置的实际值（比如 42），然后在那个位置插入 `if Rk != 42 goto exit`。

关键性质：**运行时行为完全不变**。因为 Rk 的实际值就是 42，分支永远不被 taken。但对 Verifier 的静态分析来说，它会在 fall-through 路径上把 Rk 精化为 `[42, 42]`，后续所有操作都在精确状态上继续。

这有三重效果：

1. **断言本身就是 bug 检测器**。如果 Verifier 对 Rk 的追踪已经出错（范围不包含 42），它会认为 fall-through 不可达，后续代码被当作死代码。如果后面有非法操作，Verifier 会直接接受——暴露 soundness bug。
2. **提升 State Embedding 灵敏度**。断言注入后的程序精度更高，State Embedding 在末尾做的 fold 检查区分度更大。
3. **产生更好的种子**。注入后的程序进入语料库，后续 INSERT/REPLACE 变异在精确状态基础上继续探索，后代天然保持较高精度。

从实现角度看，等值断言注入可以作为与 INSERT、REPLACE 并列的第三种变异算子，触发条件是检测到精度爆炸——某个寄存器的范围在某条指令后突然从窄变宽。

关键发现：精度恢复的手段本身就是 bug 高发区。条件分支精化（`regs_refine_cond_op`）、位运算掩码（`tnum_and`）、类型窄化——这些指令模式既**恢复精度**（让 Oracle 有效），又**触及复杂的追踪逻辑**（bug 出现的地方）。两个目标在这些指令上恰好**不矛盾**。

### 4.6 统一框架的设想

上述三个思路可以独立使用，但也存在一种将它们统一为闭环的可能性。下面详细描述这个统一流程。

#### 整体流程

系统只有一条统一的主循环。所有程序——无论是随机生成的、INSERT/REPLACE 变异的、还是断言注入产生的——都走完全相同的流程：

```
┌─→ 生成/变异程序 P
│       ↓
│   提交给 Verifier（开启 verbose log + 状态覆盖插桩）
│       ↓
│   Verifier 拒绝？→ 丢弃，回到顶部
│       ↓ 接受
│   ① 状态覆盖反馈：收集插桩点的抽象状态桶 hash
│      → 有新状态类？→ 入语料库
│      → 检测精度爆炸点（某寄存器范围桶从窄跳到宽）
│       ↓
│   ② 执行程序 P：通过 BPF_PROG_TEST_RUN 获取运行时寄存器值
│       ↓
│   ③ 多层 Oracle 检测（对每个被接受的程序，无差别执行）：
│      L0: WF 检查 → 域间矛盾？→ 触发 L1 Value Probe 确认
│      L2: State Embedding → 构造 fold + sink，重新提交
│      L3: JIT 差分 → 比较不同 JIT 配置下的执行结果
│      L4: Sanitizer → KASAN/KMSAN/KCSAN 被动监控
│       ↓
│   ④ 任何 Oracle 报告 bug？→ 记录 finding
│       ↓
│   ⑤ 精度爆炸处理：
│      如果步骤①检测到精度爆炸（寄存器 Rk 在指令 i 处范围突然变宽），
│      且步骤②已获得 Rk 在该位置的实际值 actual_value：
│      → 在指令 i 后插入 `if Rk != actual_value goto exit`
│      → 生成新程序 P'
│      → P' 回到循环入口（不做任何特殊处理，走完全相同的流程）
│       ↓
│   ⑥ 常规变异：从语料库选种子，执行 INSERT/REPLACE
└───── 回到顶部
```

#### 为什么等值断言注入不需要特殊对待

P' 回到循环入口后，和所有其他程序走完全相同的路径。但它有一个关键性质：**运行时行为与原程序 P 完全相同**（因为 Rk 确实等于 actual_value，断言永远不触发），**而 Verifier 的静态分析行为不同**——Verifier 在 fall-through 路径上将 Rk 精化为精确值。

这一个性质在统一流程中自然产生三重效果：

**效果一：断言本身就是 bug 探针。** 在步骤①中，Verifier 处理 P' 时遇到 `if Rk != 42 goto exit`。如果 Verifier 对原程序中 Rk 的追踪已经出错（范围不包含 42），它会认为 fall-through 不可达，将后续代码标记为死代码。在步骤③的 State Embedding 中，如果后续存在非法操作（sink），Verifier 会因"死代码"而接受——直接暴露 soundness bug。这不需要额外的检测机制，是 P' 经过标准 Oracle 流程的直接结果。

**效果二：State Embedding 自然变得更灵敏。** 步骤③中 State Embedding 对每个被接受的程序都执行，无差别对待。但 State Embedding 的检测灵敏度取决于 Verifier 的追踪精度——精度高时 fold 结果范围窄，`r9 != expected` 的判定有区分度；精度低时范围极宽，sink 总是被判为可达，无法区分正确与错误。P' 因为断言注入精度更高，State Embedding 对它自然更灵敏。这不是流程上的特殊对待，而是 P' 自身性质决定的。

**效果三：P' 是更好的种子。** 在步骤①中，P' 可能触发新的状态覆盖类（因为后续操作在精确值上产生的抽象状态类别，和在宽范围上产生的不同），从而入库。在步骤⑥中，后续对 P' 的 INSERT/REPLACE 变异在精确状态基础上继续探索，后代天然保持较高精度，对 Oracle 友好，同时触及 Verifier 深层精化逻辑中的 bug 高发区。

#### 闭环效应

整个系统形成一个诊断-干预循环：

1. **状态覆盖**发现精度爆炸点（诊断）
2. **等值断言注入**在爆炸点恢复精度（干预），同时产出新程序
3. 新程序经过**多层 Oracle**检测（可能直接发现 bug）
4. 新程序进入**语料库**，后续变异在精确状态上继续探索
5. 新的变异后代再次经过状态覆盖，可能发现**更深层的**精度爆炸点
6. 回到步骤 1

每一轮循环都可能将探索推进到更深的状态空间：第一轮在指令 5 处发现精度爆炸并注入断言，第二轮在断言后的指令 8 处发现新的精度爆炸，以此类推。每次注入都恢复了局部精度，使得 Oracle 在更深的位置仍然有效。

#### 域间撕裂度在框架中的角色

域间撕裂度（思路二）在这个框架中作为**语料库优先级信号**：在步骤⑥选择种子时，优先选择域间撕裂度高的程序进行变异。撕裂度高意味着 Verifier 的不同抽象域对同一寄存器的判断差异大，更可能在后续操作中暴露同步 bug。

#### 局限与开放问题

这个统一框架的耦合性较强，实际可行性需要验证：

- **精度爆炸检测**需要 per-register、per-instruction 的状态历史跟踪，比简单的 bitmap 更复杂
- **非确定性值**（如 `bpf_get_prandom_u32()` 的返回值）需要多次执行或控制输入来获取稳定的实际值
- **指令数量限制**：每次断言注入增加两条指令（比较 + 跳转），多次注入可能逼近 eBPF 的指令上限（4096 或内核版本相关的 100 万条），需要控制注入数量
- **断言注入是否会"帮助" Verifier**：断言通过 `regs_refine_cond_op()` 恢复精度，如果这个精化本身修正了 Verifier 之前的错误，可能反而掩盖了 bug。但这种情况下断言点之前的代码已经存在追踪错误，效果一（断言本身作为 bug 探针）仍然能检测到

尽管耦合性强，这个框架揭示了一个一般性问题：在 fuzzing 语义分析器时，**Oracle 的有效性取决于被测程序的性质**，因此变异策略不能独立于 Oracle 设计——两者需要协同优化。

---

## 五、相关工作定位

| 工具/论文 | 目标 | 生成策略 | Oracle | 局限 |
|-----------|------|----------|--------|------|
| syzkaller | 内核全面 | 系统调用级随机 | crash/sanitizer | accept rate 极低，不检测 correctness bug |
| Buzzer (Google) | Verifier | 结构化随机 (H/B/F) + 覆盖率变异 | Log introspection | 依赖 log 解析，跨版本脆弱 |
| BRF (FSE'24) | Runtime (JIT/Helper/Map) | 规则约束源码级生成 + 覆盖率变异 | crash/sanitizer | 不针对 Verifier correctness；Oracle 无法检测 soundness bug |
| SEV (OSDI'24) | Verifier | 覆盖率引导 | State Embedding | 需要 kernel tracer 捕获全部寄存器；循环程序无效 |
| SpecCheck (SOSP'25) | Verifier | SMT 约束生成 | Spec-based SMT | 规范编写成本高 |
| Agni (CAV'23) | Verifier 抽象算子 | 形式化验证 + 程序合成 | SMT soundness 证明 | 仅验证单指令算子，不覆盖多指令交互和 state pruning |
| BpfChecker (CCS'24) | JIT | 差分生成 | 解释器 vs JIT | 主要针对 JIT，非 Verifier |
| 本项目 | Verifier + JIT | 结构化随机 + 覆盖率变异 | 多层 Oracle (WF + Probe + Embedding + JIT Diff) | — |

---

## 六、总结

eBPF Verifier fuzzing 的核心挑战不在于生成大量程序，而在于：

1. **生成与变异**——变异算子只需 INSERT 和 REPLACE，破坏性变异的修复成本高于收益。结构化生成（Header/Body/Footer）+ 轻量级 repair 保证高 accept rate。
2. **Oracle 设计**——Verifier fuzzing 与传统 fuzzing 的根本区别在于：找的不是代码 crash，而是代码得出的语义结论是否正确。Oracle 是能否发现 correctness bug 的决定性因素。多层 Oracle（WF → Value Probe → State Embedding → JIT Diff）组合覆盖不同 bug 模式。
3. **思路一：抽象状态覆盖**——代码覆盖率对状态空间盲目。对 Verifier 内部的抽象状态分桶 hash 作为补充覆盖率信号，在代码覆盖率饱和后继续引导变异探索危险状态区域。
4. **思路二：域间撕裂度**——度量同一寄存器不同抽象域之间的分歧程度，作为变异引导信号。挑战在于区分正常同步时序差和异常遗漏。
5. **思路三：等值断言注入**——用运行时实际值构造不改变程序行为的断言，恢复 Verifier 追踪精度。同时作为 bug 检测器（断言处的 soundness 检查）、Oracle 灵敏度增强器（提升 State Embedding 有效性）和高质量种子来源。
6. **统一框架**——三个思路可以独立使用，也可以组合为闭环：状态覆盖检测精度爆炸 → 断言注入恢复精度并检测 → 产出程序继续被引导。耦合性强，可行性待验证。
7. **一般性观察**——fuzzing 语义分析器时，变异策略与 Oracle 不能独立设计。精度恢复手段（条件精化、位掩码）恰好也是 bug 高发区，两个目标不矛盾。
