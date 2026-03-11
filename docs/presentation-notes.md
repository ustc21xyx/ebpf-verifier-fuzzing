# eBPF Verifier Fuzzing 调研汇报

---

## 一、研究背景

eBPF 允许用户往内核里注入字节码程序。内核有一个叫 Verifier 的静态验证器，负责在程序加载时检查它是否安全——追踪每个寄存器的类型和值范围，拒绝一切可能越界访问或无限循环的程序。

Verifier 是 eBPF 安全模型的唯一屏障。如果 Verifier 判断错了——说一个程序安全但实际上不安全——攻击者就能利用这个"不可能出现的值"来做越界读写，最终提权或容器逃逸。近几年这类 CVE 不少，比如 CVE-2021-3490、CVE-2023-2163，根因都是 Verifier 的 **soundness bug**：它维护的抽象状态没有正确覆盖所有可能的具体状态。

研究目标是：**自动化发现 Verifier 的 correctness bug，而非仅仅是 crash。**

围绕这个目标，核心挑战可以拆成两个问题：

1. **怎么生成能触发 Verifier 深层逻辑的 eBPF 程序？**
2. **怎么判断一个不会 crash 的程序是否暴露了 Verifier 的 bug？**

---

## 二、问题一：生成与变异

### 现有工作怎么做的

先看看别人是怎么生成 eBPF 程序的，大概有这么几类：

- **syzkaller**：在系统调用级别随机生成 `bpf()` 的参数。探索空间大，但 accept rate 极低（大约 19.5%），生成的程序也过于简单。
- **Buzzer（Google）**：用 Header/Body/Footer 的结构化方式生成，Header 初始化寄存器、Body 随机填充、Footer 保证合法退出。然后用 KCOV 收集覆盖率做变异引导。这是目前最主流的方案。
- **BRF（FSE'24）**：从 Verifier 源码提取了 226 条语义规则来约束生成，而且是在 C 源码层写程序再用 LLVM 编译成字节码，accept rate 能到 98%。不过它的目标是 Runtime（JIT、Helper、Map），不是 Verifier。Oracle 也只是 crash/sanitizer。
- **Agni（CAV'23）**：这个比较特别，它不是 fuzzer，是形式化验证工具。直接从 Verifier 的 C 源码自动提取抽象算子转成 SMT 公式，验证 soundness。如果不满足就用 differential synthesis 自动生成反例。发现了 27 个 bug，但只能验证单条指令的抽象算子，不覆盖多指令交互和 state pruning。

### 变异策略：只需要 INSERT 和 REPLACE

这是一个比较重要的经验发现。定义了 11 种变异算子，但实际启用的只有两种，各 50% 权重：

- **INSERT**：在 body 随机位置插入一条随机指令
- **REPLACE**：把 body 中一条随机指令替换成新的

其余的 DELETE、SWAP、SPLICE 等全部关掉了。

为什么？因为破坏性变异（删除、交换）会打碎程序的控制流和数据依赖。理论上可以通过 repair 修复，但修复成本远高于收益——一次 DELETE 可能导致跳转失效、寄存器生命周期断裂、栈未初始化等连锁问题。而 INSERT 和 REPLACE 基本保持了程序的骨架，配合简单的 repair（修复未初始化寄存器、除零、重新补丁跳转偏移）就能恢复到可接受状态。

变异循环采用两阶段策略：前 5% 全随机生成填充语料库，后 95% 从语料库选高覆盖率条目做变异。每次变异后过一遍 repair + repatch 流水线。

---

## 三、问题二：Oracle 设计

### 为什么这个问题这么难

传统 fuzzer 靠 crash 信号就够了。但 Verifier 的 soundness bug 通常不会 crash——Verifier 说安全，程序正常运行，只是它实际能做的事超出了 Verifier 声称的范围。所以需要 Oracle 来回答：**Verifier 的静态分析结论和程序的实际行为是否一致？**

这是 Verifier fuzzing 和普通内核 fuzzing 最根本的区别。

### 现有工作的 Oracle 方法

大概有这么几种思路：

**第一种：Crash / Sanitizer（syzkaller、BRF 用的）**

最基础的方式，观察内核是否 crash 或触发 KASAN/KMSAN。通用性强，但致命问题是无法检测 correctness bug。Verifier 说安全、程序正常跑、但实际值超出声称范围——这种情况不会触发任何 sanitizer，恰恰是最危险的 bug 类型。

**第二种：Log Introspection（Buzzer 的方式）**

解析 Verifier 的 verbose log，提取每条指令后寄存器的范围声明，然后构造 probe 程序获取运行时实际值来比较。比如 log 说 `R1=[0,255]`，实际跑出来 R1=300，那就是 soundness bug。

优点是直接验证 Verifier 的静态声明。问题是**强依赖 log 格式**，Verifier log 的格式在不同内核版本之间经常变，维护成本高。

**第三种：State Embedding（SEV，OSDI'24）**

这个比较巧妙。核心思路是：不解析 log，让 Verifier 自己暴露追踪错误。

做法是：先执行原始程序拿到运行时寄存器值，然后在程序出口嵌入一个"折叠块"，把所有寄存器的值通过 XOR+ADD 混合到一个累加器 R9，再嵌入一个 sink：`if R9 == expected then r10 = 0`（写只读寄存器，非法操作）。

如果 Verifier 正确追踪了寄存器，它知道 R9 的范围包含 expected，sink 可达，就会拒绝（正确行为）。如果 Verifier 追踪出错了，它认为 `R9 != expected` 恒真，sink 不可达，就会接受——这就暴露了 soundness bug。

关键是 Verifier 不需要精确追踪，只要保证 over-approximation（范围包含实际值）就行，这正是 soundness 的定义。宽范围不会导致误报。

SEV 发现了 15 个 logic bug，其中 2 个可以用来提权。局限是循环程序无效（widening 导致范围太宽，sink 总是可达）。

**第四种：跨运行时差分（BpfChecker，CCS'24）**

同一个 eBPF 程序在多个独立实现的运行时上跑——Linux 内核、Solana rBPF（Rust 实现）、Windows eBPF——比较执行结果。发现了 28 个实现缺陷，拿了 $800K 赏金。但主要检测的是实现差异，不是 Verifier soundness bug。

**第五种：Spec-based SMT（SpecCheck/Veritas，SOSP'25）**

把 eBPF 指令语义和安全性质编码成形式化规范，用 SMT solver 验证 Verifier 的行为是否满足规范。发现了 15 个 bug，还归纳了 4 类根因。问题是规范编写成本极高。

### 方法总结

| 方法 | 代表 | 能检测 correctness bug | 主要局限 |
|------|------|----------------------|----------|
| Crash/Sanitizer | syzkaller, BRF | 不能 | 仅内存安全问题 |
| Log Introspection | Buzzer | 能 | 依赖 log 格式 |
| State Embedding | SEV | 能 | 循环无效 |
| 跨运行时差分 | BpfChecker | 能（实现差异） | 主要 JIT/Runtime |
| Spec-based SMT | SpecCheck | 能 | 规范成本高 |
| 形式化验证 | Agni | 能 | 仅单指令算子 |

核心观察：检测 correctness bug 的关键在于获取 Verifier 的内部状态，而且没有单一方法能覆盖所有 bug 类型。一个自然的思路是把这些方法分层组合起来，按开销从低到高依次应用，互补覆盖。

---

## 四、关键心得与思考

### 4.1 Verifier Fuzzing 和传统 Fuzzing 的根本区别

这一点我觉得是最核心的认识。

传统 fuzzing 找的是代码本身的 bug——crash、内存越界之类的。代码覆盖率是一个好的引导信号，因为覆盖更多路径就意味着更多机会触发 bug。

但 Verifier fuzzing 完全不同。这里不是在找 Verifier 代码的 crash——Verifier 的代码可以完美执行，没有任何异常。要找的是它**对寄存器范围的判断是否正确**。

这就导致一个根本问题：**即使覆盖了 Verifier 100% 的代码路径，也不能说明什么。**

举个例子，Verifier 中 `adjust_reg_min_max_vals()` 处理加法时，代码路径是固定的——读操作数范围，算结果范围，更新。覆盖率告诉你"这行代码执行了"，但没法告诉你"这次算出来的 `[0, 510]` 是否正确包含了实际值 `512`"。

所以 Oracle 不是锦上添花，而是 Verifier fuzzing 能否发现 correctness bug 的决定性因素。

### 4.2 所有人都把寄存器状态用在了 Oracle 端

既然真正重要的是寄存器状态，一个自然的追问是：能不能用它来引导变异？

答案是：**目前所有现有工作都没有做到。** Buzzer、SEV、BRF、BpfChecker——所有人都把寄存器的实际值用在 Oracle 端（判定 bug），变异引导用的还是传统的代码覆盖率。

直接用运行时寄存器值引导变异很难，核心原因是因果关系是反的——变异的是指令序列（输入），寄存器值是执行后的结果（输出）。你改一条 `add r1, 3` 变成 `add r1, 5`，对最终 R1 的影响取决于前面所有指令的累积效果。这本质上是程序合成问题。

### 4.3 思路一：抽象状态覆盖

既然代码覆盖率不够，能不能找到更匹配的反馈信号？

我想到的方案是：不追踪"Verifier 执行了哪行代码"，而是追踪"Verifier 在关键决策点产生了什么样的抽象状态"。

同一行代码可以处理完全不同的抽象状态。比如同样是处理加法运算，一次输入是窄范围，一次输入跨越了有符号零——代码覆盖率认为没区别，但后者更可能在后续的符号转换中暴露 bug。

一种可能的做法是在 Verifier 的关键函数出口处插桩，对寄存器的抽象状态做某种分桶 hash——比如按范围宽度、符号特征等维度离散化，让代码路径相同但抽象状态不同的程序也能被识别为新覆盖。

历史 CVE 表明，"跨零 + 窄范围"是最危险的组合。状态覆盖能自动引导 fuzzer 探索这些危险区域。

这个思路不只适用于 BPF Verifier。任何语义分析器——编译器优化器、类型检查器、静态分析工具——都有同样的问题：bug 不在代码执行本身，而在代码得出的语义结论，代码覆盖率对此天然盲目。但 BPF Verifier 特别适合落地，因为状态结构明确（5 个数值域 × 10 个寄存器），正确性标准也有精确的数学定义（over-approximation）。

据我了解，现有工作中没有人将 Verifier 的抽象状态作为覆盖率信号。

### 4.4 思路二：域间撕裂度作为变异信号

Verifier 对同一个寄存器同时维护三套互相重叠的抽象域：64-bit 范围、32-bit 范围、按位已知状态（tnum）。大量历史 CVE 的根因正是这些域之间的同步失败——32-bit 推导和 64-bit 推导脱节（CVE-2020-8835），或边界推导与 tnum 产生矛盾（CVE-2021-3490）。

想法是：度量同一寄存器不同域之间的撕裂程度，作为变异引导信号。比如，如果一次变异让 32-bit 域认为是精确值，但 64-bit 域认为是全范围，这种巨大的域间分歧就可能意味着同步逻辑存在遗漏。现有的 WF 检查（前面 Oracle 部分提到的 Layer 0）已经在做这件事的二值版本——检测域间是否存在逻辑矛盾。把它扩展为连续度量，用作变异引导信号而非仅作判定，是一个值得尝试的方向。

但需要注意：Verifier 正常操作中本来就有域间分歧。任何 ALU32 操作后，32-bit 范围先更新，64-bit 范围要等同步函数调用后才更新。这是设计行为，不是 bug。如何区分"正常的同步时序差"和"异常的同步遗漏"，是这个信号落地的主要挑战。

### 4.5 思路三：等值断言注入

这个想法来自对 State Embedding 瓶颈的思考。

State Embedding 只在 Verifier 精确追踪时才有效。如果 Verifier 的范围很宽，fold 出来的 expected 值一定在范围内，sink 总是可达，Oracle 就无法区分正确和错误——完全失效。

所以需要想办法让 Verifier 保持精确追踪。但"保持精度"不等于"生成简单程序"——精度和复杂度是不同的维度。全未知标量的程序精度为零但也能被接受；纯常量的程序精度满但太简单不会触发 bug。真正想要的是第三类：先引入未知值，再通过某种方式恢复精度，然后在精确状态上做复杂运算。

具体的做法是：执行一个程序，拿到某个寄存器 Rk 在某个位置的实际值（比如 42），然后在那个位置插入一条等值断言——"如果 Rk 不等于 42 就跳到 exit"。

这条断言有一个关键性质：**运行时永远不触发**。因为 Rk 的实际值就是 42，分支不会被 taken，程序行为完全不变。但对 Verifier 的静态分析来说，它会在 fall-through 路径上把 Rk 精化为精确值 [42, 42]，后续所有操作都在精确状态上继续。

这样做有三个效果：

1. **断言本身就是 bug 检测器。** 如果 Verifier 对 Rk 的追踪已经出错（范围不包含 42），它会认为 fall-through 不可达，后续代码被当作死代码。如果后面有非法操作，Verifier 会直接接受——暴露 soundness bug。
2. **提升 State Embedding 的灵敏度。** 断言注入后的程序精度更高，State Embedding 在程序末尾做的 fold 检查区分度更大，更容易检测到后续的追踪错误。
3. **产生更好的种子。** 注入后的程序进入语料库，后续 INSERT/REPLACE 变异在精确状态基础上继续探索，后代天然保持较高精度。

从实现角度看，等值断言注入可以作为与 INSERT、REPLACE 并列的第三种变异算子。触发条件是检测到精度爆炸——某个寄存器的范围在某条指令后突然从窄变宽。

### 4.6 观察：变异策略与 Oracle 不能独立设计

上面几个思路指向一个更一般性的问题。

传统 fuzzing 中，变异策略和 bug 检测是独立的：变异负责生成输入，Oracle 负责判定结果，两者互不关心。但在 Verifier fuzzing 中，**Oracle 的有效性取决于被测程序的性质**——State Embedding 需要 Verifier 精确追踪才能工作。

这意味着变异策略必须考虑 Oracle 的需求。抽象状态覆盖让 fuzzer 探索到更多危险的状态区域；等值断言注入让 Oracle 在这些区域有足够的检测灵敏度。两者一个负责"到达危险地带"，一个负责"在危险地带看得清楚"。

更广泛地说，fuzzing 任何语义分析器可能都有这个特点：你不仅要生成能触发 bug 的输入，还要生成能让你的检测手段有效工作的输入。精度恢复的手段（条件精化、位运算掩码）恰好也是 bug 高发区，这两个目标不矛盾——这可能是 Verifier 作为抽象解释器的结构性质。

---

## 五、相关工作一览

| 工具/论文 | 目标 | 生成策略 | Oracle | 局限 |
|-----------|------|----------|--------|------|
| syzkaller | 内核全面 | 系统调用级随机 | crash/sanitizer | accept rate 极低 |
| Buzzer | Verifier | 结构化随机 + 覆盖率变异 | Log introspection | 依赖 log 格式 |
| BRF (FSE'24) | Runtime | 规则约束源码级生成 | crash/sanitizer | 非 Verifier |
| SEV (OSDI'24) | Verifier | 覆盖率引导 | State Embedding | 循环无效 |
| SpecCheck (SOSP'25) | Verifier | SMT 约束生成 | Spec-based SMT | 规范成本高 |
| Agni (CAV'23) | Verifier 算子 | 形式化验证 + 合成 | SMT 证明 | 仅单指令 |
| BpfChecker (CCS'24) | JIT | 差分生成 | 跨运行时比较 | 主要 JIT |

---

## 六、总结

1. **生成与变异**——变异算子只需 INSERT 和 REPLACE，破坏性变异的修复成本高于收益。
2. **Oracle 是决定性因素**——Verifier fuzzing 找的不是代码 crash，而是语义判断是否正确。没有 Oracle 就无法发现 correctness bug。
3. **思路一：抽象状态覆盖**——代码覆盖率对状态空间盲目。对 Verifier 内部的抽象状态分桶 hash 作为补充覆盖率信号，引导 fuzzer 探索危险状态区域。
4. **思路二：域间撕裂度**——度量同一寄存器不同抽象域之间的分歧程度，作为变异引导信号。挑战在于区分正常同步时序差和异常遗漏。
5. **思路三：等值断言注入**——用运行时实际值构造不改变程序行为的断言，恢复 Verifier 追踪精度，同时作为 bug 检测器和高质量种子来源。
6. **一般性观察**——fuzzing 语义分析器时，变异策略与 Oracle 不能独立设计，两者需要协同。
