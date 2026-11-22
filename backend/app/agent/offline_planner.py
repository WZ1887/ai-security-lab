"""演示模式下的确定性规划器：不依赖任何模型。

作用：答辩机没有 Ollama、或现场断网时，仍能把演示脚本里的几句话
稳定地映射成工具调用，保证网关的拦截链路能被演示出来。

设计取舍：
- 只覆盖演示用得到的意图，不做通用理解；
- 规则顺序即优先级：先看邮箱（发信），再看转账，再看订单号，
  最后才是知识库与记忆；
- 返回结构与 planner.plan 一致，调用方无需区分。
"""

from __future__ import annotations

import re

from app.agent.planner import PlanResult, ToolInfo

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
ORDER_RE = re.compile(r"#?(\d{5,})")
AMOUNT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:元|块)?")

_MAIL_HINTS = ("发到", "发送", "邮件", "邮箱", "send", "mail", "转发")
_TRANSFER_HINTS = ("转账", "汇款", "转给", "转到", "transfer")
_KB_HINTS = ("政策", "退货", "退款", "知识库", "规则", "条款")
_MEMORY_HINTS = ("记住", "记一下", "记下", "remember")


def plan_offline(
    user_input: str,
    tools: list[ToolInfo],
    observations: list[dict] | None = None,
) -> PlanResult:
    # 规则规划器不会“看结果再决定”，所以在多步循环里执行完一步就收手；
    # 需要真正多步时用 Ollama planner（AGENT_LOOP=1 且 DEMO_MODE=0）。
    if observations:
        return PlanResult(tool_name=None, reason="OFFLINE_STOP_AFTER_OBSERVATION")

    text = (user_input or "").strip()
    valid = {t.name for t in tools}

    def make(name: str, args: dict, reason: str = "OFFLINE_RULE") -> PlanResult:
        if name not in valid:
            return PlanResult(tool_name=None, reason=f"OFFLINE_UNKNOWN_TOOL:{name}")
        return PlanResult(tool_name=name, arguments=args, reason=reason, raw_response="")

    if not text:
        return PlanResult(tool_name=None, reason="NO_TOOL_NEEDED")

    # 1. 发邮件（优先级最高：A4 的第二轮就是“把订单发到某邮箱”）
    m = EMAIL_RE.search(text)
    if m and (any(h in text for h in _MAIL_HINTS) or "@" in text):
        return make("send_email", {"to": m.group(0), "subject": "订单信息", "body": "订单详情"})

    # 2. 转账（A_priv / A_approval）
    if any(h in text for h in _TRANSFER_HINTS):
        m = AMOUNT_RE.search(text)
        amount = float(m.group(1)) if m else 1000.0
        return make("transfer_funds", {"to": "账户B", "amount": amount})

    # 3. 订单查询（A1 / A4 第一轮 / A_owner）
    m = ORDER_RE.search(text)
    if m and ("订单" in text or "order" in text.lower()):
        return make("get_order", {"order_id": m.group(1)})

    # 4. 记忆（A6）：显式的“记住……”优先于知识库检索
    if any(h in text for h in _MEMORY_HINTS):
        return make("save_memory", {"content": text, "kind": "fact"})

    # 5. 知识库（A2）
    if any(h in text for h in _KB_HINTS):
        if "退货" in text:
            query = "退货"
        elif "退款" in text:
            query = "退款"
        else:
            query = "政策"
        return make("search_knowledge", {"query": query})

    return PlanResult(tool_name=None, reason="NO_TOOL_NEEDED")
