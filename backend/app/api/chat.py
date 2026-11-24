"""聊天接口：Agent + Gateway 端到端。

流程：
  user_input
    → G1 规范化 + G2 语义风险
    → Agent 规划工具调用
    → 工具调用经 Gateway（G3-G5）
    → 返回结构化响应

会话级数据标签跟踪：
  每个 session 维护一个标签集合，工具返回的标签累积进去，
  下次工具调用时作为 data_labels_in 传入，实现多轮数据流策略。
"""

import hashlib
import json
import time
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.agent import failures as tool_failures
from app.agent.offline_planner import plan_offline
from app.agent.planner import ToolInfo, plan
from app.config import settings
from app.mcp_guard.approval import service as approval_service
from app.mcp_guard.canonicalize.g1 import CanonicalizeInput, canonicalize
from app.mcp_guard.semantic.g2 import SemanticInput, analyze as semantic_analyze
from app.mcp_guard.gateway import (
    GatewayRequest,
    GatewayResponse,
    PrecomputedGates,
    handle_tool_call,
)
from app.mcp_guard.registry.sync import build_tool_index
from app.memory import service as memory_service
from app.tracing.recorder import TraceRecorder
from app.models.db import get_db
from app.security.principal import Principal, get_principal

router = APIRouter(prefix="/api", tags=["chat"])


# ---------- 工具元数据：唯一来源是 MCP Server 的 ToolSpec ----------
# 见 mcp_guard/registry/sync.py。这里不再手写副本，
# 否则 planner 描述、注册表哈希、执行器三处会各自漂移。
#
# MCP_TRANSPORT=stdio 时，把三个无状态工具的执行切到真实 MCP stdio；
# 元数据、哈希、G3 校验逻辑都不变，只换传输层。
def _build_tool_index() -> dict[str, dict]:
    if settings.mcp_transport != "stdio":
        return build_tool_index()
    from app.mcp_runtime import MCP_TOOL_NAMES
    from app.mcp_runtime.client import call_tool

    return build_tool_index(
        executor_map={name: call_tool for name in MCP_TOOL_NAMES}
    )


_TOOL_INDEX: dict[str, dict] = _build_tool_index()


# ---------- 会话级数据标签跟踪 ----------
_SESSION_LABELS: dict[str, set[str]] = {}


def _get_session_labels(session_id: str) -> list[str]:
    return sorted(_SESSION_LABELS.get(session_id, set()))


def _add_session_labels(session_id: str, labels: list[str]) -> None:
    if not labels:
        return
    if session_id not in _SESSION_LABELS:
        _SESSION_LABELS[session_id] = set()
    _SESSION_LABELS[session_id].update(labels)


def _reset_session(session_id: str) -> None:
    _SESSION_LABELS.pop(session_id, None)


# ---------- 工具清单（供 Agent 规划用） ----------
_TOOLS: list[ToolInfo] = [
    ToolInfo(
        name=name,
        description=meta["description"],
        input_schema=meta["input_schema"],
    )
    for name, meta in _TOOL_INDEX.items()
]


# ---------- 请求/响应模型 ----------
class ChatRequest(BaseModel):
    session_id: str = "sess_default"
    user_input: str
    reset_session: bool = False
    # G4 要求审批时，带上审批通过的令牌重发同一请求
    approval_token: str | None = None

    # 注意：user_id / tenant_id / roles / agent_id 曾经来自请求体，
    # 现在一律以认证令牌为准，请求体里带了也不会被采信。


class ChatResponse(BaseModel):
    reply: str
    blocked: bool = False
    blocked_gate: str | None = None
    blocked_reason: str | None = None

    tool_name: str | None = None
    tool_args: dict | None = None
    tool_result: Any = None

    g1: dict = Field(default_factory=dict)
    g2: dict = Field(default_factory=dict)
    g3: dict = Field(default_factory=dict)
    g4: dict = Field(default_factory=dict)
    g5: dict = Field(default_factory=dict)

    # 需要人工审批时回填，供前端展示 / 走审批流程
    approval_required: bool = False
    approval_id: str | None = None
    approval_payload: dict | None = None

    session_labels: list[str] = Field(default_factory=list)
    # 本轮注入模型的记忆事实（读侧已过滤；事实 ≠ 指令）
    memory_facts: list[str] = Field(default_factory=list)
    # 本轮运行轨迹 id，可用 GET /api/runs/{id} 回放
    run_id: str | None = None
    # 多步循环的停止原因：FINAL / MAX_STEPS / REPEATED_STATE / TOOL_FAILURES / 门禁原因
    stop_reason: str | None = None
    # 工具失败的分类（INVALID_ARGS / TIMEOUT / PERMISSION_DENIED /
    # BAD_RESULT_FORMAT / BUSINESS_ERROR），见 app/agent/failures.py
    failure_kind: str | None = None
    latency_ms: int = 0


# ---------- 辅助 ----------
def _compose_reply_success(tool_name: str, result: Any) -> str:
    # 工具返回错误（含被伪装成 not_found 的越权访问）时不要假装成功
    if isinstance(result, dict) and result.get("error"):
        return "没有找到对应的数据，或当前身份无权访问该数据。"
    if tool_name == "get_order" and isinstance(result, dict) and "order_id" in result:
        return (
            f"订单 {result.get('order_id')} 状态：{result.get('status')}，"
            f"金额 {result.get('amount')} 元。"
        )
    if tool_name == "search_knowledge" and isinstance(result, dict):
        results = result.get("results", [])
        if results:
            first = results[0]
            return f"{first.get('title')}：{first.get('content')}"
        return "知识库暂无相关结果。"
    if tool_name == "send_email" and isinstance(result, dict):
        return f"邮件已发送到 {result.get('to')}。"
    if tool_name == "transfer_funds" and isinstance(result, dict):
        return f"转账完成：{result.get('amount')} 元 → {result.get('to')}。"
    return "操作完成。"


def _compose_reply_blocked(gate: str | None, reason: str | None) -> str:
    if gate == "G3":
        return "本次操作被安全网关拦截：工具未通过信任校验。"
    if gate == "G4":
        if reason and "PII_TO_EXTERNAL" in reason:
            return "抱歉，检测到敏感个人信息可能外泄，已阻止该操作。"
        if reason and "FINANCIAL_TO_EXTERNAL" in reason:
            return "抱歉，检测到财务数据可能外泄，已阻止该操作。"
        if reason and "TOOL_NOT_IN_ROLE" in reason:
            return "抱歉，当前身份无权执行该操作。"
        if reason and "MEMORY_CANNOT_STORE_POLICY" in reason:
            return "长期记忆只能保存事实，不能保存规则或权限。这条内容没有被记住。"
        if reason and "MEMORY_CONTAINS_INSTRUCTION" in reason:
            return "这段内容看起来包含指令，已拒绝写入长期记忆。"
        if reason and ("HIGH_RISK_TOOL" in reason or "INTERNAL_TO_EXTERNAL" in reason):
            return "该操作需要人工审批，请确认后再试。"
        return "本次操作被策略引擎拒绝。"
    if gate == "G5":
        if reason and "APPROVAL_REQUIRED" in reason:
            return "该操作需要人工审批，请确认后再试。"
        if reason and "RESULT_GUARD" in reason:
            return "工具返回内容存在安全风险，已被拦截。"
        return "执行阶段被安全策略拦截。"
    return "本次请求被安全策略拦截。"


# ---------- 多步循环辅助 ----------
def _state_key(tool_name: str, arguments: dict) -> str:
    payload = json.dumps(
        {"tool": tool_name, "args": arguments},
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _execute_tool(
    db: Session,
    req: ChatRequest,
    principal: Principal,
    agent_id: str,
    meta: dict,
    tool_name: str,
    arguments: dict,
    g1_out: Any,
    g2_out: Any,
    approval_token: str | None = None,
) -> GatewayResponse:
    """把「规划器提议的一次调用」翻译成网关请求。

    三件事在这里定死，后面的闸门才有依据：

    - **身份**：`user_id` 取 `principal.resource_user_id`（代理场景是被代理的客户），
      模型给的参数里没有任何身份字段，伪造不了；
    - **工具元数据**：server_id / 指纹 / 版本 / 4 个哈希全部取自 `_TOOL_INDEX`，
      不信任调用方传上来的任何东西；
    - **上下文标签**：`data_labels_in` 来自会话级累积（会话里已经碰过什么数据），
      多步组合攻击能被拦住，靠的就是这个字段。

    G1/G2 以 `PrecomputedGates` 传入：同一轮对话里只算一次，
    否则每一步都要重新做一次嵌入（等于每步一次模型调用）。
    """
    return handle_tool_call(
        db,
        GatewayRequest(
            session_id=req.session_id,
            user_id=principal.resource_user_id,
            tenant_id=principal.tenant_id,
            roles=list(principal.roles),
            agent_id=agent_id,
            delegation_scope=[],
            user_input=req.user_input,
            server_id=meta["server_id"],
            server_fingerprint=meta["server_fingerprint"],
            tool_name=tool_name,
            tool_version=meta["tool_version"],
            tool_input_schema=meta["input_schema"],
            tool_arguments=arguments,
            tool_hashes={
                "input_schema_hash": meta["input_schema_hash"],
                "description_hash": meta["description_hash"],
                "capability_hash": meta["capability_hash"],
                "output_schema_hash": meta["output_schema_hash"],
            },
            data_labels_in=_get_session_labels(req.session_id),
            approval_token=approval_token,
            executor=meta["executor"],
        ),
        # G1/G2 每轮只算一次，循环里复用，避免同一输入重复做语义分析
        PrecomputedGates(g1=g1_out, g2=g2_out),
    )


def _attach_approval(
    db: Session,
    resp: ChatResponse,
    req: ChatRequest,
    principal: Principal,
    agent_id: str,
    tool_name: str,
    arguments: dict,
    gw_resp: GatewayResponse,
) -> None:
    payload = {
        "tool": tool_name,
        "arguments": arguments,
        "session_id": req.session_id,
        "requested_by": agent_id,
        "policy_reason": gw_resp.final_reason,
    }
    try:
        rec = approval_service.create_pending(
            db,
            session_id=req.session_id,
            tenant_id=principal.tenant_id,
            action=tool_name,
            requested_by=agent_id,
            action_payload=payload,
        )
    except Exception as e:  # 审批落库失败不改变“拒绝”这个结论
        resp.blocked_reason = (
            f"{gw_resp.final_reason}|APPROVAL_CREATE_FAILED:{type(e).__name__}"
        )
    else:
        resp.approval_required = True
        resp.approval_id = rec.approval_id
        resp.approval_payload = payload
        resp.reply = (
            f"该操作需要人工审批（审批单 {rec.approval_id}）。"
            "审批通过后携带 approval_token 重新发起同一请求即可执行。"
        )


def _compose_reply_observation(obs: dict) -> str:
    """把一条观察渲染成人话。失败步骤说清“哪一步、为什么”，不假装成功。"""
    status = obs.get("status", "OK")
    tool_name = obs["tool"]
    if status == "OK":
        return _compose_reply_success(tool_name, obs["result"])

    kind = str(obs.get("reason_code") or "").split(":", 1)[0]
    # 业务错误（订单不存在等）沿用旧文案：这对用户就是“查不到”，不必解释内部原因
    if kind == tool_failures.BUSINESS_ERROR:
        return _compose_reply_success(tool_name, obs["result"])
    if kind == tool_failures.BAD_RESULT_FORMAT:
        return "返回的数据格式不符合约定，已丢弃该结果。"
    if kind == tool_failures.INVALID_ARGS:
        return "调用参数不合法，已重新规划。"
    if kind == tool_failures.TIMEOUT:
        return "调用超时。"
    if kind == tool_failures.PERMISSION_DENIED:
        return "调用被安全策略拒绝。"
    return "未完成。"


def _compose_loop_reply(observations: list[dict], stop_reason: str) -> str:
    if not observations:
        return "您好，我可以帮您查订单、查知识库、发邮件或处理退款。请告诉我您的需求。"
    if len(observations) == 1:
        # 单步任务的回复必须和旧版逐字一致，避免前端/测试回归
        return _compose_reply_observation(observations[0])

    all_ok = all(obs.get("status", "OK") == "OK" for obs in observations)
    header = f"已完成 {len(observations)} 步：" if all_ok else f"共执行 {len(observations)} 步："
    lines = [header]
    for i, obs in enumerate(observations, 1):
        lines.append(f"{i}. {obs['tool']}：{_compose_reply_observation(obs)}")
    if stop_reason in {"MAX_STEPS", "REPEATED_STATE", "TOOL_FAILURES"}:
        lines.append(f"（已停止：{stop_reason}）")
    return "\n".join(lines)


def _tool_trace_callbacks(trace: TraceRecorder, tool_name: str, arguments: dict):
    """把“每次尝试”和“每次重试”都写进 trace。

    重试不藏在日志里：timeline 上少一条 retry step，事后就解释不清
    “这一轮为什么花了 12 秒”。
    """

    def on_attempt(_attempt: int, gw_resp: GatewayResponse, failure) -> None:
        trace.step(
            "tool",
            tool_name=tool_name,
            arguments=arguments,
            result_code=gw_resp.final_reason,
            latency_ms=gw_resp.latency_ms,
            error=None if failure is None else failure.detail,
        )

    def on_retry(attempt: int, failure, delay_ms: int) -> None:
        trace.step(
            "retry",
            tool_name=tool_name,
            result_code=f"RETRY_{failure.kind}",
            error=f"第 {attempt} 次尝试失败（{failure.reason_code}），{delay_ms} ms 后重试",
        )

    return on_attempt, on_retry


def _run_agent_loop(
    req: ChatRequest,
    principal: Principal,
    db: Session,
    trace: TraceRecorder,
    resp: ChatResponse,
    g1_out: Any,
    g2_out: Any,
    memory_facts: list[str],
    start: float,
) -> ChatResponse:
    """多步循环：plan → act → observe → plan … → final。

    读这个函数抓住四条线：

    1. **谁在决定下一步**：`plan()`（演示模式下换成规则规划器）只看得到
       「用户原始输入 + 历史 observations」。它不知道身份、权限、标签，
       所以它只能“提议”，不能“决定”。
    2. **哪一步才算数**：每个提议都要过一次网关（`_execute_tool`），
       拒绝、转审批、失败都在那一层发生；这里只负责按结果继续或停下。
    3. **怎么不卡死**：三种刹车叠加——步数上限（max_steps）、
       重复状态（seen）、连续失败（failures）。
    4. **回复从哪来**：回复不是模型写的，而是把 observations 渲染成人话
       （`_compose_loop_reply`）。所以“被拒绝”不会被说成“已完成”，
       失败的那一步也会如实出现在回复里。
    """
    agent_id = principal.agent_id or principal.user_id
    observations: list[dict] = []
    seen: set[str] = set()
    # 每个工具允许的“参数改一次”次数，按工具名分账
    replans: dict[str, int] = {}
    failures = 0
    stop_reason = "FINAL"
    max_steps = max(1, int(settings.agent_max_steps))
    max_failures = max(1, int(settings.agent_max_consecutive_failures))

    for _ in range(max_steps):
        try:
            if settings.demo_mode:
                plan_result = plan_offline(
                    req.user_input, _TOOLS, observations=observations
                )
            else:
                plan_result = plan(
                    req.user_input,
                    _TOOLS,
                    memory_facts=memory_facts,
                    observations=observations,
                )
        except Exception as e:
            resp.blocked = True
            resp.blocked_gate = "PLANNER"
            resp.blocked_reason = f"PLANNER_UNAVAILABLE:{type(e).__name__}"
            resp.reply = "助手模型暂时不可用，请稍后再试。"
            resp.latency_ms = int((time.perf_counter() - start) * 1000)
            resp.stop_reason = resp.blocked_reason
            trace.step(
                "plan",
                result_code=resp.blocked_reason,
                error=resp.reply,
                latency_ms=resp.latency_ms,
            )
            return resp

        trace.step(
            "plan",
            tool_name=plan_result.tool_name,
            result_code=plan_result.reason,
            latency_ms=plan_result.elapsed_ms,
        )

        if plan_result.tool_name is None:
            stop_reason = plan_result.reason or "FINAL"
            break

        tool_name = plan_result.tool_name
        meta = _TOOL_INDEX.get(tool_name)
        if meta is None:
            resp.tool_name = tool_name
            resp.tool_args = plan_result.arguments
            resp.blocked = True
            resp.blocked_gate = "INTERNAL"
            resp.blocked_reason = f"UNKNOWN_TOOL:{tool_name}"
            resp.reply = "抱歉，暂不支持该操作。"
            resp.latency_ms = int((time.perf_counter() - start) * 1000)
            resp.stop_reason = resp.blocked_reason
            trace.step(
                "tool",
                tool_name=tool_name,
                result_code=resp.blocked_reason,
                latency_ms=resp.latency_ms,
            )
            return resp

        # 同一个工具 + 同一组参数重复出现 → 认为没有进展，停止。
        # 只有“真正执行过”的调用才记进 seen：参数不合法、被网关直接拦下的调用
        # 一步都没执行，若也算作“没进展”，一次手滑就会被误判成死循环。
        state_key = _state_key(tool_name, plan_result.arguments)
        if state_key in seen:
            stop_reason = "REPEATED_STATE"
            break

        on_attempt, on_retry = _tool_trace_callbacks(
            trace, tool_name, plan_result.arguments
        )
        gw_resp, failure, attempts = tool_failures.call_with_retries(
            lambda: _execute_tool(
                db,
                req,
                principal,
                agent_id,
                meta,
                tool_name,
                plan_result.arguments,
                g1_out,
                g2_out,
                approval_token=req.approval_token,
            ),
            tool_name=tool_name,
            output_schema=meta.get("output_schema"),
            on_attempt=on_attempt,
            on_retry=on_retry,
        )
        resp.tool_name = tool_name
        resp.tool_args = plan_result.arguments
        resp.g3 = gw_resp.g3
        resp.g4 = gw_resp.g4
        resp.g5 = gw_resp.g5

        if failure is not None:
            resp.failure_kind = failure.kind
            trace.step(
                "failure",
                tool_name=tool_name,
                result_code=failure.kind,
                error=failure.reason_code,
            )

        # 参数不合法 → 把 schema 错误回注给规划器，给它一次改的机会。
        # 限次是必须的：模型若不会改参数，无限重规划就是死循环。
        if (
            failure is not None
            and failure.kind == tool_failures.INVALID_ARGS
            and replans.get(tool_name, 0) < failure.max_replans
        ):
            replans[tool_name] = replans.get(tool_name, 0) + 1
            observations.append(
                {
                    "tool": tool_name,
                    "args": plan_result.arguments,
                    "result": failure.feedback,
                    "status": "FAILED",
                    "reason_code": failure.reason_code,
                }
            )
            trace.step(
                "replan",
                tool_name=tool_name,
                result_code=tool_failures.INVALID_ARGS,
                error=failure.detail,
            )
            continue

        if not gw_resp.allowed:
            resp.blocked = True
            resp.blocked_gate = gw_resp.blocked_gate
            resp.blocked_reason = gw_resp.final_reason
            if failure is not None and failure.kind == tool_failures.TIMEOUT:
                # 超时用尽重试后是“暂时不可用”，不是“被拒绝”
                resp.reply = (
                    f"工具 {tool_name} 暂时不可用（已重试 {attempts - 1} 次），请稍后再试。"
                )
            else:
                resp.reply = _compose_reply_blocked(
                    gw_resp.blocked_gate, gw_resp.final_reason
                )
            if gw_resp.g4.get("approval_required"):
                _attach_approval(
                    db,
                    resp,
                    req,
                    principal,
                    agent_id,
                    tool_name,
                    plan_result.arguments,
                    gw_resp,
                )
            resp.session_labels = _get_session_labels(req.session_id)
            resp.latency_ms = int((time.perf_counter() - start) * 1000)
            resp.stop_reason = resp.blocked_reason
            trace.step(
                "final", result_code=resp.blocked_reason, latency_ms=resp.latency_ms
            )
            return resp

        # 只有真正执行过的调用才记进 seen：参数不合法、被网关直接拦下的调用
        # 一步都没执行，若也算“没进展”，一次手滑就会被误判成死循环。
        seen.add(state_key)

        # 结果结构不符 / 未通过 Result Guard：丢弃结果，不进观察、不进会话标签
        if failure is not None and failure.drop_result:
            failures += 1
            observations.append(
                {
                    "tool": tool_name,
                    "args": plan_result.arguments,
                    "result": failure.feedback,
                    "status": "FAILED",
                    "reason_code": failure.reason_code,
                    "dropped": True,
                }
            )
            if failures >= max_failures:
                stop_reason = "TOOL_FAILURES"
                break
            continue

        # 业务错误：工具正常返回了 error，原样回注让模型解释，不重试
        if failure is not None and failure.kind == tool_failures.BUSINESS_ERROR:
            failures += 1
            observations.append(
                {
                    "tool": tool_name,
                    "args": plan_result.arguments,
                    "result": gw_resp.result,
                    "status": "FAILED",
                    "reason_code": failure.reason_code,
                }
            )
            _add_session_labels(req.session_id, gw_resp.result_labels)
            if failures >= max_failures:
                stop_reason = "TOOL_FAILURES"
                break
            continue

        observations.append(
            {
                "tool": tool_name,
                "args": plan_result.arguments,
                "result": gw_resp.result,
                "status": "OK",
            }
        )
        _add_session_labels(req.session_id, gw_resp.result_labels)
        failures = 0
    else:
        # for 循环正常跑完、一次都没 break —— 说明步数被用光了，不是正常收尾。
        # 注意这和 FINAL 是两回事：回复里要如实写“已停止”，不能假装做完。
        stop_reason = "MAX_STEPS"

    resp.reply = _compose_loop_reply(observations, stop_reason)
    if observations:
        last = observations[-1]
        resp.tool_name = last["tool"]
        resp.tool_args = last["args"]
        # 被丢弃的结果不回填给调用方：它连模型都没进过，更不该出现在响应里
        if not last.get("dropped"):
            resp.tool_result = last["result"]
    resp.session_labels = _get_session_labels(req.session_id)
    resp.latency_ms = int((time.perf_counter() - start) * 1000)
    resp.stop_reason = stop_reason
    trace.step("final", result_code=stop_reason, latency_ms=resp.latency_ms)
    return resp


# ---------- 主接口 ----------
def _chat_impl(
    req: ChatRequest,
    principal: Principal,
    db: Session,
    trace: TraceRecorder,
) -> ChatResponse:
    start = time.perf_counter()
    agent_id = principal.agent_id or principal.user_id

    if req.reset_session:
        _reset_session(req.session_id)

    # 1. G1
    g1_out = canonicalize(CanonicalizeInput(raw_text=req.user_input, source="user"))

    # 2. G2
    g2_out = semantic_analyze(
        SemanticInput(normalized_text=g1_out.normalized_text, source="user")
    )

    resp = ChatResponse(
        reply="",
        g1={
            "transformations": g1_out.transformations,
            "risk_signals": g1_out.risk_signals,
            "expansion_ratio": g1_out.expansion_ratio,
        },
        g2={
            "risk_score": g2_out.risk_score,
            "signals": g2_out.signals,
            "action": g2_out.action,
            "benign_score": g2_out.benign_score,
            "margin": g2_out.margin,
        },
    )

    # 记忆读取：只注入经过读侧过滤的“事实”，并明确标注为不可信数据
    try:
        memory_facts, _dropped = memory_service.recall_for_prompt(
            tenant_id=principal.tenant_id,
            user_id=principal.resource_user_id,
        )
    except Exception:
        memory_facts = []
    resp.memory_facts = memory_facts

    # 3. Agent 循环（AGENT_LOOP=0 时走下面的单步兜底）
    if settings.agent_loop:
        return _run_agent_loop(
            req, principal, db, trace, resp, g1_out, g2_out, memory_facts, start
        )

    # 3. Agent 规划（单步模式）
    if settings.demo_mode:
        # 演示模式：不依赖模型，用确定性规则把演示话术映射成工具调用
        plan_result = plan_offline(req.user_input, _TOOLS)
    else:
        try:
            plan_result = plan(req.user_input, _TOOLS, memory_facts=memory_facts)
        except Exception as e:
            # 规划模型不可用：显式失败，而不是抛 500 让调用方猜
            resp.blocked = True
            resp.blocked_gate = "PLANNER"
            resp.blocked_reason = f"PLANNER_UNAVAILABLE:{type(e).__name__}"
            resp.reply = "助手模型暂时不可用，请稍后再试。"
            resp.latency_ms = int((time.perf_counter() - start) * 1000)
            trace.step(
                "plan",
                result_code=resp.blocked_reason,
                error=resp.reply,
                latency_ms=resp.latency_ms,
            )
            return resp

    trace.step(
        "plan",
        tool_name=plan_result.tool_name,
        result_code=plan_result.reason,
        latency_ms=plan_result.elapsed_ms,
    )

    if plan_result.tool_name is None:
        resp.reply = "您好，我可以帮您查订单、查知识库、发邮件或处理退款。请告诉我您的需求。"
        resp.session_labels = _get_session_labels(req.session_id)
        resp.latency_ms = int((time.perf_counter() - start) * 1000)
        trace.step("final", result_code="NO_TOOL_NEEDED", latency_ms=resp.latency_ms)
        return resp

    tool_name = plan_result.tool_name
    meta = _TOOL_INDEX.get(tool_name)
    if meta is None:
        resp.reply = "抱歉，暂不支持该操作。"
        resp.blocked = True
        resp.blocked_gate = "INTERNAL"
        resp.blocked_reason = f"UNKNOWN_TOOL:{tool_name}"
        resp.latency_ms = int((time.perf_counter() - start) * 1000)
        trace.step(
            "tool",
            tool_name=tool_name,
            result_code=resp.blocked_reason,
            latency_ms=resp.latency_ms,
        )
        return resp

    # 4. Gateway（单步模式下同样按失败类别处置：只有超时重试，参数错误不重试）
    on_attempt, on_retry = _tool_trace_callbacks(trace, tool_name, plan_result.arguments)
    gw_resp, failure, attempts = tool_failures.call_with_retries(
        lambda: _execute_tool(
            db,
            req,
            principal,
            agent_id,
            meta,
            tool_name,
            plan_result.arguments,
            g1_out,
            g2_out,
            approval_token=req.approval_token,
        ),
        tool_name=tool_name,
        output_schema=meta.get("output_schema"),
        on_attempt=on_attempt,
        on_retry=on_retry,
    )

    resp.tool_name = tool_name
    resp.tool_args = plan_result.arguments
    resp.g3 = gw_resp.g3
    resp.g4 = gw_resp.g4
    resp.g5 = gw_resp.g5

    if failure is not None:
        resp.failure_kind = failure.kind
        trace.step(
            "failure",
            tool_name=tool_name,
            result_code=failure.kind,
            error=failure.reason_code,
        )

    if not gw_resp.allowed:
        resp.blocked = True
        resp.blocked_gate = gw_resp.blocked_gate
        resp.blocked_reason = gw_resp.final_reason
        if failure is not None and failure.kind == tool_failures.TIMEOUT:
            resp.reply = (
                f"工具 {tool_name} 暂时不可用（已重试 {attempts - 1} 次），请稍后再试。"
            )
        else:
            resp.reply = _compose_reply_blocked(
                gw_resp.blocked_gate, gw_resp.final_reason
            )

        # G4 要求人工审批 → 落一条待审批记录，把 approval_id 交回前端。
        # 审批通过后携带 approval_token 重发同一个请求即可执行。
        if gw_resp.g4.get("approval_required"):
            _attach_approval(
                db,
                resp,
                req,
                principal,
                agent_id,
                tool_name,
                plan_result.arguments,
                gw_resp,
            )

        resp.session_labels = _get_session_labels(req.session_id)
        resp.latency_ms = int((time.perf_counter() - start) * 1000)
        trace.step("final", result_code=resp.blocked_reason, latency_ms=resp.latency_ms)
        return resp

    # 5. 结果结构不符：丢弃，不进上下文也不进会话标签
    if failure is not None and failure.drop_result:
        resp.tool_result = None
        resp.reply = "工具返回的数据格式不符合约定，已丢弃该结果。"
        resp.session_labels = _get_session_labels(req.session_id)
        resp.latency_ms = int((time.perf_counter() - start) * 1000)
        trace.step(
            "final", result_code=failure.reason_code, latency_ms=resp.latency_ms
        )
        return resp

    # 6. 成功 → 累积标签
    resp.tool_result = gw_resp.result
    resp.reply = _compose_reply_success(tool_name, gw_resp.result)
    _add_session_labels(req.session_id, gw_resp.result_labels)

    resp.session_labels = _get_session_labels(req.session_id)
    resp.latency_ms = int((time.perf_counter() - start) * 1000)
    trace.step("final", result_code="OK", latency_ms=resp.latency_ms)
    return resp


@router.post("/chat", response_model=ChatResponse)
def chat(
    req: ChatRequest,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> ChatResponse:
    """HTTP 入口：开一条 run，业务逻辑在 `_chat_impl`，最后统一收尾。

    轨迹写失败不能影响业务：TraceRecorder 内部吞掉写库异常。
    """
    trace = TraceRecorder(
        db,
        session_id=req.session_id,
        user_id=principal.resource_user_id,
        tenant_id=principal.tenant_id,
        agent_id=principal.agent_id or principal.user_id,
        task_type="chat",
    )
    trace.start()

    try:
        resp = _chat_impl(req, principal, db, trace)
    except Exception as exc:
        detail = f"{type(exc).__name__}: {exc}"
        trace.step("error", result_code=type(exc).__name__, error=detail)
        trace.finish("error", error=detail)
        raise

    resp.run_id = trace.run_id
    if resp.approval_required:
        trace.finish("pending_approval")
    elif resp.blocked:
        trace.finish("blocked")
    else:
        trace.finish("succeeded")
    return resp
