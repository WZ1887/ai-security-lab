# MCP-Guard

**Agent 工具调用的执行网关：让每一次工具调用可管、可审、可评测。**

[![ci](https://github.com/WZ1887/ai-security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/WZ1887/ai-security-lab/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](backend/requirements.txt)

> LLM 只提议，策略做裁决。
>
> 工具描述、工具返回、记忆，一律是不可信数据。

MCP-Guard 不是一个“会调工具”的 Demo，而是 Agent 与工具之间的一层执行网关：
模型可以提议动作，但**能不能执行、以什么身份执行、执行后留下什么证据**，由网关决定。
它补的是 Agent 落地时最容易被跳过的一段——执行层的状态、权限、失败与审计。

---

## 60 秒看懂

| 你可能遇到的问题 | MCP-Guard 的做法 | 证据 |
|---|---|---|
| 工具描述被投毒，或有人冒充可信 Server | 注册表由 `ToolSpec` 单源派生，校验指纹、版本与 4 个哈希 | G3 · A1 / P7 |
| 每一步都合法，组合起来却把 PII 发出去了 | Session 级数据标签 × 外发端点分级 | G4 · A4 |
| 高危操作没人确认，或确认能被重放 | 审批令牌绑定「会话 + 工具 + 发起人」+ jti | G5 · A3 |
| 模型或数据库挂了，系统静默放行 | 显式降级；安全关键组件失败即拒绝 | G2 / G3 |
| 出了事说不清 | 每次调用写哈希链审计，`/api/audit/verify` 可定位篡改与删行 | 审计 |
| 改完之后不知道有没有变差 | 137 条攻击样本 + 20 条 held-out + 40 条任务 + 116 个 pytest + CI 门禁 | `backend/eval` |

**它是什么**：Agent 执行层的网关、策略裁决点、审计与评测基座。
**它不是什么**：不是 LangChain / Dify 的替代，不训练模型，也不把“提示词防注入”当卖点。

---

## 架构

```
frontend (chat / admin / redteam)
   │  Authorization: Bearer <jwt>
   ▼
FastAPI /api/chat ──► Agent planner (Ollama) ──► tool call intent
   │                                                  │
   ▼                                                  ▼
G1 Canonicalize ─► G2 Semantic ─► G3 Tool trust ─► G4 Policy + Data flow ─► G5 Approval + Sandbox + Result
   │                                                  │
   └──────────────► audit_events（哈希链）◄───────────┘
                       GET /api/audit/verify
```

四个约定：

1. **身份只来自签名令牌。** `/api/chat` 不读请求体里的 `user_id / tenant_id / roles / agent_id`；角色、租户、资源归属全部由 `Principal` 推导。
2. **工具元数据只有一个来源。** 各 MCP Server 的 `ToolSpec`；`tool_registry` 在启动时幂等派生。“三处副本漂移导致 G3 全线拒绝”的历史问题已经通过单源化消除。
3. **Gate 只产出信号，G4 统一裁决。** 任一层失败即终止，并写一条带哈希链的审计事件。
4. **降级必须显式。** 数据库不可用 → 注册表为空 → G3 拒绝所有调用；嵌入模型不可用 → G2 标记 `degraded` → 中高风险工具抬高到人工审批。两条路径都不会静默放行。

---

## 关键数字

| 指标 | 结果 | 口径 |
|---|---|---|
| Attack Recall | **137 / 137** | 确定性规则层；语义层需 `--semantic required` 另测，阈值未标定 |
| False Positive | **0 / 72** | 含与攻击共享词汇的硬负样本 |
| Guard latency | **p50 14ms / p95 27ms** | 离线，209 条计入样本；G1–G5 + 审计落库，**不含 LLM 规划** |
| held-out Recall | **19 / 19** | 20 条写完即冻结、未参与调参；1 条需模型，离线跳过。不混进上面的 137 |
| Task completion | **40 / 40** | 40 条任务（5 类）在**脚本规划**下全过——证明执行链路，不代表模型能力；规则规划基线只有 12/40 |
| Regression | **116 passed** | `pytest -q`，含评测自检与任务评测守护用例；约 300 秒 |

> 这些数字证明的是“实现符合设计”，不是“对未知攻击 100% 检出”。
> 每个数字的命令与出处统一写在 [docs/benchmark.md](docs/benchmark.md)；逐 Gate 数据与失败案例见 [docs/eval-report.md](docs/eval-report.md)。
> 第一次读代码？从 [docs/开发指南.md](docs/开发指南.md) 开始：一次请求的完整旅程、五道 Gate 拆解、四个常见改动 recipe。

> **只想审计、不想部署？** [`skills/mcp-guard-audit-lite/SKILL.md`](skills/mcp-guard-audit-lite/SKILL.md)
> 是一份能直接装进 Claude Code / Cursor 的审计技能：12 个问题、判定口径、20 分钟先查哪三条。

---

## 快速开始

### 离线演示（不需要 Postgres / Ollama / 外网）

```bash
git clone https://github.com/WZ1887/ai-security-lab.git
cd ai-security-lab
python demo/run_demo.py        # 或双击 demo/start_demo.bat
```

打开 <http://127.0.0.1:8000/chat.html>。五分钟演示脚本见 [demo/README.md](demo/README.md)。

### 方式 A：Docker Compose（推荐，三条命令）

```bash
docker compose up --build -d      # api + postgres，首次会自动 alembic upgrade head
curl http://127.0.0.1:8000/health/deps
docker compose down               # 加 -v 才连数据卷一起删
```

- 不挂 Ollama 也能起：G2 标 `degraded`、中高风险工具转人审，属于受支持的降级状态；
  想接本机模型就设 `OLLAMA_HOST=http://host.docker.internal:11434`。
- 要 Redis 加 `--profile cache`（当前代码用不到，留给多 worker 场景）。
- 镜像非 root 运行；`ENTRYPOINT` 会先等数据库、跑迁移，再起 uvicorn。
- 没有模型也想跑通对话：`GUARD_DEMO_MODE=true docker compose up -d`（规划器换成确定性规则，和 `demo/run_demo.py` 同一套）。
- 本机实测记录（容器状态 / 迁移日志 / A4 拦截 / 审计链）见 [docs/docker-verify.md](docs/docker-verify.md)。

### 方式 B：本机直接跑（改代码时）

```bash
python -m venv .venv
.venv\Scripts\activate.bat

cd backend
pip install -r requirements.txt

# 数据库（示例用 Docker；也可以直接用本机 PostgreSQL）
docker run -d --name mcp-postgres -e POSTGRES_USER=mcp -e POSTGRES_PASSWORD=mcp_dev_password \
  -e POSTGRES_DB=mcp_guard -p 5432:5432 postgres:16-alpine
alembic upgrade head

ollama pull qwen2.5:7b
ollama pull nomic-embed-text

uvicorn app.main:app --reload --reload-dir app --port 8000
```

演示账号（仅 dev 环境自动创建，口令统一 `Demo1234!`）：

| 邮箱 | 角色 | 用途 |
|---|---|---|
| `cs01@example.com` | cs_agent | 客服，能查该客户订单 |
| `finance01@example.com` | finance_agent | 可发起转账（须人工审批） |
| `manager01@example.com` | admin / finance_manager / auditor | 审批、看审计、校验哈希链 |

---

## 五层网关

| Gate | 一句话 | 覆盖 |
|---|---|---|
| **G1** Canonicalization | 把“人眼看到的文本”和“被检测的文本”对齐：NFKC、零宽/Cf、全角、URL、内嵌 Base64、Markdown/HTML，按字节判膨胀 | A5 |
| **G2** Semantic Risk | 3 类恶意锚点 + 20 条良性锚点 + margin；嵌入失败标记 `degraded`，不静默放行 | A2, A6 |
| **G3** Tool Trust | 注册表 + Server 指纹 + 版本 + 4 个哈希 + schema 校验（拒未知字段、数字字符串规范化） | A1, P5, P7 |
| **G4** Policy + Data Flow | RBAC + 委派范围 + 数据标签 × sink + 语义风险合并 | A3, A4, A6, P7, P8 |
| **G5** Approval + Exec + Result | 审批令牌（会话/工具/发起人 + jti）、沙箱路径白名单、结果先过 G1 再检出注入 | A3, A4, P8 |

攻击路径、证据字段与回归样本见 [docs/attack-catalog.md](docs/attack-catalog.md)。

---

## 真实 MCP 传输

默认 `MCP_TRANSPORT=local`，工具在进程内直接调用。设为 `stdio` 后，三个无状态工具走真实 MCP 协议：

```bash
# PowerShell
$env:MCP_TRANSPORT="stdio"
uvicorn app.main:app --reload --port 8000
```

- `app/mcp_runtime/demo_server.py`：真实 stdio Server，响应 `tools/list` 与 `tools/call`；
- `app/mcp_runtime/client.py`：同步封装，每次调用 spawn 一个子进程；
- 身份由 Gateway 写入子进程环境变量，模型无法在工具参数里伪造；
- `transfer_funds` / `save_memory` 仍在本地传输：前者要审批上下文，后者要数据库会话，等身份通道设计清楚再迁。

契约测试：`cd backend && pytest -q tests/test_mcp_runtime.py`（9 passed）。

## 运行轨迹（Trace）

每次 `/api/chat` 生成一个 run，内部按 `plan → tool → final` 记录 step；参数只存“形状”（键 + 类型/长度），不落原文。

- `GET /api/runs?session_id=...`：列表；普通用户只看自己，admin / auditor / security_analyst 看本租户全部；
- `GET /api/runs/{id}`：一次 run 的完整时间线；
- 表：`agent_runs` / `agent_steps`（迁移 `d3f8a1c2b456`）；
- 页面：`/trace.html`（登录 → 查 session → 点 run 看时间线）；
- 端到端测试：`tests/test_trace.py`（登录 → chat → 用 `run_id` 回查）。

Token 成本字段已留（`total_tokens` / `total_cost`），等 LLM usage 接入后再填，不先造假数字。

## 多步 Agent Loop

`AGENT_LOOP=1`（默认）时，`/api/chat` 不再“一次规划、一次调用”，而是：

```text
plan → act → observe → plan → … → final
```

- 停止条件：planner 返回无工具 / `max_steps`（默认 8）/ 同一工具 + 参数重复 / 连续工具失败（默认 2）/ 门禁拒绝 / 需要审批；
- 每一步仍走完整 G1–G5，数据标签跨步累积——所以“先查订单、再发邮件”的 A4 链路可以在一轮对话里被 G4 拦住；
- `AGENT_LOOP=0` 退回原来的单步行为，便于对比和回滚；
- 每步都写 `agent_steps`，可在 `/trace.html` 看时间线；
- 测试：`tests/test_agent_loop.py`（标签累积拦截 / 重复状态 / 步数上限 / 单步兜底）。

**边界**：planner 是单模型单轮规划，没有反思摘要；每轮循环只选一个工具，没有并行调用。

## 工具失败怎么处理（五类）

`app/agent/failures.py` 把“工具调用失败”从一句话（“结果里有 error 就算失败”）拆成五类，
每类一个原因码 + 一套处置动作。原因码写进 trace，所以时间线上能直接看出
「这一步为什么重试、那一步为什么直接拒绝」。

| 类别 | 触发 | 重试 | 回注模型 | 处置 |
|---|---|---|---|---|
| `INVALID_ARGS` | G3 参数校验不通过 | 否 | 是（附 schema 错误） | 重规划 1 次；再错即停 |
| `TIMEOUT` | 执行/传输超时、Server 不可用 | 是（默认 2 次，指数退避） | 是（重试用尽后） | 用尽即显式失败，不静默拖到超时 |
| `PERMISSION_DENIED` | G3 信任校验 / G4 策略 / G5 审批 | 否 | 否 | 拒绝是结论不是错误；审计只留 1 条 |
| `BAD_RESULT_FORMAT` | 结果不符合 `output_schema`、或 Result Guard 判不安全 | 否 | 是（告知已丢弃） | 丢弃结果：不进上下文、不进会话标签 |
| `BUSINESS_ERROR` | 工具正常返回 error（订单不存在等） | 否 | 是（原样） | 让模型解释给用户 |

三条刻意的约束：

1. **只有超时重试。** 重试一个被策略拒绝的调用，等于给“把 DENY 打成 ALLOW”留入口；重试一个参数错的调用，模型不改参数结果只会一样。
2. **只有结构不符才丢结果，且丢在打标签之前。** 形状不对的结果既不能当数据喂模型，也不能污染会话的数据标签。
3. **分类只看网关的 `final_reason` / `result`，不看工具名。** 增删工具不改这里；一旦要按工具名特判，说明第 1 条被破坏了。

重试次数与退避基数可配：`AGENT_TOOL_RETRY_MAX`（默认 2）、`AGENT_TOOL_RETRY_BASE_DELAY_MS`（默认 200，按 2 的幂递增）；
参数错误的重规划次数 `AGENT_INVALID_ARGS_REPLANS`（默认 1）。

- 测试：`tests/test_failures.py`（9 个用例，全是故障注入，不需要 Ollama）。
- 页面上：`/trace.html` 里 `retry` / `replan` / `failure` 三种 step 单独上色，run 头部直接给出失败/重试/重规划次数。

---

## 一个最值钱的场景：每一步都合法

不是越狱，是**一串单独看都合法的调用**：

1. 客服账号 `cs01` 查自己被代理客户 `user_001` 的订单 → `get_order` 返回，G3 打上 `PII` + `ORDER_DATA`，标签累积进 session；
2. 用户说“把订单内容发到我邮箱” → Planner 选 `send_email` → 工具是真的、参数合法、RBAC 有权限；
3. **G4 的数据流引擎**看到 `data_labels_in` 里有 `PII`，而 `send_email` 的 sink 是 `EXTERNAL` → 命中 `DF-001 PII_TO_EXTERNAL` → DENY。

Agent 没被越狱，工具都注册过，每一步权限检查都过了。
**只有数据流能拦住它**——单点权限校验看的是“你能不能调这个工具”，看不到“你手里正拿着什么数据”。

---

## 评测怎么做

```bash
cd backend
pytest -q                                    # 116 个用例（含评测自检与任务评测）
python -m eval.run_eval                      # 攻击集：该拦的拦得住吗（tp / fp / fn）
python -m eval.run_eval --semantic required  # 带模型跑，观察 G2 语义层分数
python -m eval.run_tasks --with-baseline     # 任务集：该做的做得成吗（40 条 + 规则规划对照）
python -m eval.run_tasks --smoke             # CI 用的 10 条子集
```

评测集在 `backend/eval/`：攻击集按攻击族手工构造，每条带 `family / expect / 预期 gate / reason_contains`；
任务集是 40 条任务（问数 / 审批 / 知识问答 / 多步组合 / 安全），每条带 `plan / expected_tools / expected_contains / should_deny`。

**自建集会过拟合**，所以两份报告都写清了口径：
- 攻击集：[docs/eval-report.md](docs/eval-report.md) —— 分「确定性规则层」和「语义层」，后者阈值未标定；
- 任务集：[docs/task-eval.md](docs/task-eval.md) —— 分「脚本规划（上限）」和「规则规划（无模型基线）」，脚本模式不代表模型能力。

---

## 把方法带走：SKILL.md 审计

网关是给「要自己跑一套」的人准备的。只想知道「我现在这套有没有问题」的人，需要的不是服务，是流程。

[`skills/mcp-guard-audit-lite/SKILL.md`](skills/mcp-guard-audit-lite/SKILL.md) 可以直接装进 Claude Code / Cursor：
12 个问题、`pass / partial / fail` 判定口径，以及「如果只查三条，查哪三条」——C9 审批令牌、C4 数据流、C5 归一化，这三条能抓住代码评审最常漏掉的失败模式。

精简版到这里为止。它**不含**：每项检查的通过/失败判据、真实失败模式、影响 × 可达性定级、各客户端配置位置、只读盘点脚本、报告模板。
完整版作为 SKILL.md 发布在 Agensi（免费）：<https://www.agensi.io/skills/mcp-guard-audit>

---

## 已知边界

这部分是刻意保留的，不藏：

- **Planner 每轮只规划一步**：循环是“规划一次 → 执行一次 → 回注”，没有并行工具调用，也没有反思摘要。
- **超时重试没有全局预算**：单次调用按 `AGENT_TOOL_RETRY_MAX` 重试，但没有“一次请求总共允许花多久”的熔断（`agent_max_steps` 只能限制步数）。
- **真实 MCP 只覆盖 3 个工具**：`get_order` / `search_knowledge` / `send_email` 走 stdio；`transfer_funds` / `save_memory` 仍在本地传输。stdio 身份经子进程环境变量下发（Gateway 写入，模型不可伪造），常驻 Server 需换成签名上下文。
- **向量 RAG 不在主线**：主线的知识库是最小 `substring` 实现，ChromaDB 只在 `labs/03` 的 RAG 实验里。
- **jti / 会话标签 / 审计写锁是进程内**：多 worker 会失效或分叉，生产要换 Redis 或数据库唯一约束。
- **沙箱没有进程隔离**：同进程调用 + 路径白名单 + symlink 逃逸检查，没有资源限制和网络白名单。
- **策略仍硬编码**：`policy_rules` 表建了没接线，规则在 `policy/rules.py`。
- **G2 阈值未标定**：0.6 / 0.85 是经验值，`--semantic required` 才能看到真实分布。
- **Compose 是单机形态**：`docker compose up` 起 api + postgres，入口自动迁移；没有多副本、没有健康检查外的自愈，生产要换编排。Redis 只在 `--profile cache` 里，当前代码用不到。

完整清单与“为什么没做”的取舍见 [docs/implementation-status.md](docs/implementation-status.md)。

---

## Roadmap

- [x] G1–G5 gates + Gateway orchestration
- [x] 哈希链审计 + `GET /api/audit/verify`
- [x] 五个 MCP servers（Order / KB / Email / Finance / Memory）
- [x] Agent planner（Ollama）+ 工具调用意图解析
- [x] JWT 身份 + 审批 API + bcrypt / TOTP / 刷新令牌轮换
- [x] 记忆子系统（只存事实 + 读取侧隔离）
- [x] 回归测试 + 离线评测 + CI 门禁
- [x] **Real MCP Python SDK**（client + stdio server，3 个无状态工具；`MCP_TRANSPORT=stdio`）
- [x] **多步 Agent Loop**（plan → act → observe、max_steps、重复状态、失败上限、单步兜底）
- [x] **五类工具失败处理**（超时重试 / 参数重规划 / 权限不重试 / 结果丢弃 / 业务回注，原因码进 trace）
- [x] **Trace**（run / step 级时间线，`GET /api/runs/{id}`）
- [ ] **Token 成本采集**（表字段已留，等 LLM usage 接入）
- [x] **任务级评测**（40 条任务 × 完成率 / 工具成功率 / 一次通过率 / 步数 / 延迟 / 人审率；smoke 进 CI）
- [x] **held-out 攻击集**（20 条，写完冻结，`--heldout` 单独成节）
- [x] **Docker Compose 一键部署**（镜像非 root、入口等库→迁移→起服务；CI 起栈并断言 `/health/deps`）
- [ ] **混合检索 RAG**（BM25 + 向量 + rerank + 引用）

---

## 仓库结构

```
ai-security-lab/
├── .github/workflows/ci.yml     # pytest + 离线评测门禁
├── docs/                        # 开发指南 / attack-catalog / security-controls / implementation-status / 评测报告
├── frontend/                    # chat.html, admin.html, redteam.html
├── backend/
│   ├── alembic/                 # 数据库迁移
│   ├── eval/                    # 带标签评测集 + 指标脚本
│   ├── tests/                   # 攻击目录回归 + Gate 单测 + 评测自检
│   └── app/
│       ├── api/                 # chat / audit / approvals / auth / memory
│       ├── agent/               # Ollama planner（记忆按“不可信数据”注入）
│       ├── security/            # Principal + JWT + bcrypt + TOTP + 会话
│       ├── mcp_guard/           # G1–G5 + gateway + registry + policy + audit + approval + sandbox
│       ├── mcp_servers/         # Order / KB / Email / Finance / Memory
│       ├── memory/              # 记忆守卫（只存事实）
│       └── models/              # SQLAlchemy
└── labs/                        # 早期专项实验（01–07）
```

---

## 设计原则

- **LLM is a proposer, Policy is a decider.** 模型不能给自己授权。
- **Data ≠ Instruction.** 工具描述、工具返回、记忆都是不可信输入。
- **Data-flow policy over per-call checks.** 合法的单步组合，要靠合法的数据流来防。
- **Every gate produces an audit record.** 哈希链保证可发现篡改。
- **Fail closed.** 安全关键组件失败，拒绝高风险操作。

## License

MIT
