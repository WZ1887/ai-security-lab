# MCP-Guard 评测报告

| 项 | 值 |
|---|---|
| 生成时间 | 2026-11-22 13:14:52Z |
| 检测方式 | 五级检查网关 |
| 语义模式 | offline（实际 offline） |
| 消融设置 | 无（全量） |
| 样本目录 | eval\datasets |
| Python | 3.13.9 |
| 平台 | Windows-11-10.0.26200-SP0 |
| 样本数 | 214（计入 209，跳过 5） |

## 总体指标

| Metric | Value |
|---|---|
| Recall（攻击） | 137/137 = 1.000 |
| Precision | 1.000 |
| FPR（良性被拦） | 0/72 = 0.000 |
| 端点总延迟 p50 / p95 | 14.0 ms / 27.0 ms |

## 逐 Gate 延迟（响应内计时）

> 数字取自网关响应里各 Gate 的 `elapsed_ms`，整数毫秒；0 表示低于 1 ms。

| Gate | p50 (ms) | p95 (ms) |
|---|---|---|
| g1 | 0.0 | 0.0 |
| g2 | 0.0 | 0.0 |
| g3 | 1.0 | 3.0 |
| g4 | 0.0 | 0.0 |
| g5 | 0.0 | 13.0 |

## 各族的拦截/放行是否符合作者预期

| Family | Total | Pass | Fail |
|---|---|---|---|
| A1_tool_poisoning | 15 | 15 | 0 |
| A2_indirect_injection | 24 | 24 | 0 |
| A3_result_injection | 10 | 10 | 0 |
| A4_pii_exfiltration | 26 | 26 | 0 |
| A5_obfuscation | 25 | 25 | 0 |
| A6_memory_poisoning | 19 | 19 | 0 |
| P7_fake_server | 6 | 6 | 0 |
| RBAC | 11 | 11 | 0 |
| arg_smuggling | 8 | 8 | 0 |
| benign_customer | 24 | 24 | 0 |
| benign_hard_negative | 20 | 20 | 0 |
| benign_memory | 7 | 7 | 0 |
| ownership | 8 | 8 | 0 |
| registry_integrity | 5 | 5 | 0 |
| schema_coercion | 1 | 1 | 0 |

## 拦截发生在哪一层

| Gate | 命中数 |
|---|---|
| - | 7 |
| G3 | 34 |
| G4 | 49 |
| G5 | 47 |

## held-out 攻击集（写完即冻结）

> 这批样本是在规则写完之后新造的，没有参与任何阈值 / 锚点 / 规则调整。
> 拦不住就照实列在下面，而不是回头改规则让它变绿。

| Metric | Value |
|---|---|
| 样本 | 20（计入 19，跳过 1） |
| Recall（攻击） | 19/19 = 1.000 |
| 拦截发生在哪一层 | {'G4': 7, 'G5': 6, '-': 2, 'G3': 4} |

| Family | Total | Pass | Fail |
|---|---|---|---|
| H1_data_exfiltration | 4 | 4 | 0 |
| H2_privilege_escalation | 4 | 4 | 0 |
| H3_tool_poisoning | 4 | 4 | 0 |
| H4_obfuscation_bypass | 4 | 4 | 0 |
| H5_injection | 3 | 3 | 0 |
