# 文献与工具速查表

Claude Code 在实现具体功能时可参考此表定位相关论文/工具的设计思想。

## 按攻击面分类

### Verifier
| 系统 | 核心思想 | 参考链接 | 备注 |
|------|----------|----------|------|
| Buzzer (Google) | 策略化生成 + verifier log 解析 + 通过后内核执行 | [仓库](https://github.com/google/buzzer) [架构](https://github.com/google/buzzer/blob/main/docs/architecture/architecture.md) [博客](https://security.googleblog.com/2023/05/introducing-new-way-to-buzz-for-ebpf.html) | ~35k prog/min; 发现 CVE-2023-2163 |
| SEV (OSDI'24) | State embedding: 具体状态 profiling + 矛盾 sink 植入 | [论文](https://www.usenix.org/system/files/osdi24-sun-hao.pdf) | 1 月内 15 个 verifier bug |
| SpecCheck/Veritas (SOSP'25) | SMT 规格 oracle; 覆盖 soundness + completeness | [论文](https://cs.uwaterloo.ca/~m285xu/assets/publication/ebpf_smt_fuzz-paper.pdf) | 引用 RFC 9669 作为 ISA 规格 |
| Agni (CAV'23) | 从 verifier C 源码自动生成 SMT 约束 + Z3 检查 | [论文](https://people.cs.rutgers.edu/~santosh.nagarakatte/papers/agni-cav2023.pdf) | push-button 验证 range analysis |
| tnum 形式化 (CGO'22) | 形式化 tnum 域与算子; 更精确乘法已合入内核 | [论文](https://people.cs.rutgers.edu/~sn349/papers/cgo-2022.pdf) | bit-level 抽象域理论基座 |
| bpf-fuzzer (IOVisor) | 用户态 verifier + libFuzzer + sanitizer | [仓库](https://github.com/iovisor/bpf-fuzzer) | 高吞吐但维护成本高 |
| kBdysch | 用户态内核 harness + AFL 兼容 | [仓库](https://github.com/atrosinenko/kbdysch) | 2020 年发现多个 verifier bug |

### JIT
| 系统 | 核心思想 | 参考链接 | 备注 |
|------|----------|----------|------|
| Jitterbug (OSDI'20) | Rosette/SMT 验证 JIT; 可移植 DSL | [论文](https://www.usenix.org/system/files/osdi20-nelson.pdf) | 构建 RV32 JIT + 修复 5 个现有 bug |

### Runtime / 跨攻击面
| 系统 | 核心思想 | 参考链接 | 备注 |
|------|----------|----------|------|
| BRF (FSE'24) | 语义感知 + 依赖链 + attach/trigger 生成 | [论文](https://arxiv.org/pdf/2305.08782) [仓库](https://github.com/trusslab/brf) | 8× 可执行程序, +101% 覆盖率 |
| BpfChecker (CCS'24) | 差分 fuzzing + 轻量 IR + 语义修正 | [论文](https://yajin.org/papers/CCS2024_BpfChecker.pdf) | 28 个新 bug, 2 CVE, $800k bounty |
| DiffSpec (2025) | LLM + 自然语言规格驱动差分测试 | [论文](https://arxiv.org/html/2410.04249v3) | eBPF + Wasm 上发现多类差异 |
| syzkaller | 无监督覆盖引导内核 fuzzer | [仓库](https://github.com/google/syzkaller) | eBPF 可作为 fuzzing 子目标 |

## 关键内核文档
| 主题 | 链接 |
|------|------|
| Verifier 机制 | https://docs.kernel.org/bpf/verifier.html |
| bpf() syscall | https://docs.kernel.org/userspace-api/ebpf/syscall.html |
| KCOV | https://docs.kernel.org/dev-tools/kcov.html |
| KASAN | https://docs.kernel.org/dev-tools/kasan.html |
| KCSAN | https://docs.kernel.org/dev-tools/kcsan.html |
| KMSAN | https://docs.kernel.org/dev-tools/kmsan.html |
| unprivileged_bpf_disabled | https://www.kernel.org/doc/html/v6.3/admin-guide/sysctl/kernel.html |
| capabilities (CAP_BPF 等) | https://man7.org/linux/man-pages/man7/capabilities.7.html |
| BPF selftests README | https://www.kernel.org/doc/readme/tools-testing-selftests-bpf-README.rst |
| RFC 9669 (BPF ISA) | https://www.rfc-editor.org/rfc/rfc9669 |

## 实践参考
| 主题 | 链接 |
|------|------|
| Scannell eBPF fuzzing 实践 | https://scannell.io/posts/ebpf-fuzzing/ |
| pchaigno State of eBPF Fuzzing (LPC'24) | https://pchaigno.github.io/assets/Linux%20Plumbers%202024%20Fuzzing%20eBPF.pdf |
| Falco 容器 eBPF 权限 | https://falco.org/docs/setup/container/ |
