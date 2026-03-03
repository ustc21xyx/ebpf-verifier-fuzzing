# Runtime/Helpers Fuzzing 目标与根因参考

## 为什么 Runtime 更难 Fuzz

Runtime/Helpers 的核心瓶颈不在"能否生成字节码"，而在：
1. **syscall 依赖链**：map 创建/更新/冻结、程序 attach、触发事件需要长序列 syscalls 与正确的对象关系
2. **并发语义与弱可观测性**：bug 以竞态、死锁、KCSAN 报警形式出现，需要调度扰动与 sanitizer 才能稳定触发

BRF (FSE'24) 明确将"语义正确程序 + syscall 依赖 + attach/trigger"作为三项核心挑战。48 小时实验比 Syzkaller 多执行 8× eBPF 程序、覆盖率高 101%。

## 高优先级根因模式

### 1. ringbuf reserve 未校验 (CVE-2021-3489)
- **NVD 描述**: bpf_ringbuf_reserve() 未检查申请大小是否 < ringbuf 大小 → 内核 OOB 写 → 可能执行任意代码
- **生成策略**: 创建小 ringbuf (如 4096 bytes) + 在 eBPF 程序中调用 bpf_ringbuf_reserve(huge_size)
- **不变量**: reserve_size < ringbuf_size（这是一个可编码的局部规格）

### 2. signed/unsigned 比较 OOB (CVE-2024-56614)
- **NVD 描述**: xsk_map_delete_elem 中 max_entries(unsigned) 与用户可控 k(signed) 比较 → OOB map writes
- **生成策略**: 系统枚举边界值 — 0, -1, INT_MIN, INT_MAX, UINT_MAX, max_entries±1
- **模板**: 各类 map 操作 + 极端参数值

### 3. test_run UAF (CVE-2025-21867)
- **NVD 描述**: bpf_prog_test_run 路径中 eth_skb_pkt_type() 出现 use-after-free
- **生成策略**: 频繁调用 PROG_TEST_RUN + 并发 prog unload/detach
- **检测**: 必须启用 KASAN

### 4. map freeze/update 竞态 (CVE-2021-4001)
- **NVD 描述**: bpf_map_update_elem 与 bpf_map_freeze 间缺锁 → 修改已冻结 map → UAF 风险
- **需要**: CAP_SYS_ADMIN 或 CAP_BPF
- **生成策略**: 双线程 — 线程 A 循环 map_update, 线程 B 循环 map_freeze
- **调度参数**: CPU 亲和性、插入延时、重试次数

### 5. bpf_timer + PREEMPT_RT (CVE-2025-21825)
- **NVD 描述**: bpf_timer 与 PREEMPT_RT 场景下的取消/释放时序问题
- **生成策略**: 创建带 timer 的 map + 并发触发 timer callback 与 map 删除
- **检测**: KCSAN + PREEMPT_RT 内核配置

## 依赖链生成策略

### 典型 syscall 序列（以 XDP 为例）
```
1. bpf(MAP_CREATE, {type=ARRAY, key_size=4, value_size=4, max_entries=256}) → map_fd
2. bpf(PROG_LOAD, {type=XDP, insns=..., license="GPL"}) → prog_fd
3. bpf(LINK_CREATE, {prog_fd, target_ifindex, attach_type=XDP}) → link_fd
4. [发包 / BPF_PROG_TEST_RUN 触发执行]
5. bpf(MAP_LOOKUP_ELEM, {map_fd, key}) → 验证执行结果
```

### 按 prog_type 的 attach/trigger 方式
| prog_type | attach 方式 | 触发方式 |
|-----------|------------|----------|
| XDP | LINK_CREATE + ifindex | 发包 / PROG_TEST_RUN |
| KPROBE | perf_event_open + ioctl | 触发目标内核函数 |
| TRACEPOINT | LINK_CREATE | 触发对应 tracepoint |
| CGROUP_SKB | PROG_ATTACH + cgroup_fd | cgroup 内发包 |
| SCHED_CLS | TC/netlink | 发包 |

**推荐优先使用 BPF_PROG_TEST_RUN**：无需真实 attach 即可触发执行，适合差分测试和快速迭代。但不覆盖 attach/detach 路径的 bug。

## 并发测试矩阵

| 操作 A | 操作 B | 风险类型 | 参考 CVE |
|--------|--------|----------|----------|
| map_update | map_freeze | UAF/竞态 | CVE-2021-4001 |
| map_delete | map_lookup | UAF | — |
| prog_load | prog_detach | 引用计数 | — |
| map_update | map_delete | 数据竞争 | — |
| link_create | link_detach | 生命周期 | — |
| timer_start | map_free | 释放时序 | CVE-2025-21825 |
| test_run | prog_unload | UAF | CVE-2025-21867 |
| ringbuf_reserve | ringbuf_drain | 并发访问 | — |

### 并发模板结构（参数化）
```
参数: {
  thread_count: 2-8,
  iterations: 10000-100000,
  cpu_affinity: [0, 1, ...] 或 random,
  delay_us: 0 / 1 / 10 / 100,  // 关键 syscall 间插入延时
  sched_yield: true/false       // 是否在关键点让出 CPU
}

线程 A: loop { operation_a(params); optional_delay(); }
线程 B: loop { operation_b(params); optional_delay(); }
检测: KCSAN 报告 / KASAN 报告 / 返回值异常 / 死锁
```

## Oracle 设计

### 1. Sanitizer oracle（必选）
- KASAN: OOB/UAF
- KMSAN: 未初始化值使用
- KCSAN: data race（采样式，需多次运行）

### 2. 局部不变量 oracle（轻量规格）
可为关键 API 编码简单不变量：
- ringbuf: `reserve_size <= ringbuf_size`
- map: `0 <= key_index < max_entries`（注意 signed/unsigned）
- refcount: `refcount > 0` 在对象存活期间

### 3. 差分 oracle（BpfChecker 风格）
同一程序在不同 runtime/配置下比较关键状态。

## 指标
- **attach_trigger_success_rate**: 成功 attach 并触发的比例（第一关键指标）
- **execution_count**: 实际执行次数
- **helper_coverage**: 按 helper ID 统计触达数（pchaigno LPC'24 指出这长期是难点）
- **map_api_coverage**: 按 map_type × operation 统计
- **race_diversity**: 并发交错模式的多样性
- **sanitizer_findings**: KASAN/KMSAN/KCSAN 报告数（去重后）

## 种子来源
- BPF selftests 的 map/helper 用例
- BRF 仓库 (https://github.com/trusslab/brf) 的示例与回归输入
- NVD 描述可复现的参数边界组合
- syzbot 的 eBPF 相关 crash 报告
