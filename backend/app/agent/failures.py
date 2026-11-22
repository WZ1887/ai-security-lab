"""工具失败的分类与处置（ISSUE-05）。

原来的 loop 只有一条判断：网关拒绝、或工具结果里带 error，就算“失败”。
这既分不清“模型传错了参数”和“订单真的不存在”，也回答不了面试里的那句
“工具调用失败你怎么处理”。

这里把失败拆成五类，每类一个原因码 + 一套处置动作；原因码写进 trace step，
于是 timeline 上能直接看出“这一步为什么重试、那一步为什么直接拒绝”。

| kind | 触发 | 重试 | 回注模型 | 处置 |
|---|---|---|---|---|
| INVALID_ARGS | G3 参数校验不通过 | 否 | 是（附 schema 错误） | 重规划 1 次，再错即停 |
| TIMEOUT | 传输/执行超时、Server 不可用 | 是（默认 2 次，指数退避） | 是（重试用尽后） | 用尽即显式失败，不静默拖到超时 |
| PERMISSION_DENIED | G3 信任校验 / G4 策略 / G5 审批 | 否 | 否 | 拒绝是结论，不是错误；审计只留 1 条 |
| BAD_RESULT_FORMAT | 结果不符合 output_schema、或 Result Guard 判定不安全 | 否 | 是（告知已丢弃） | 丢弃结果：不进观察、不进数据标签 |
| BUSINESS_ERROR | 工具正常返回 error（订单不存在等） | 否 | 是（原样） | 让模型解释给用户，不重试 |

三条设计约束（写在这里，免得后来为了“提高成功率”改坏）：

1. **只有 TIMEOUT 可重试。** 重试一个被策略拒绝的调用，等于给“把 DENY 打成 ALLOW”
   留入口；重试一个参数错的调用也没意义——模型不改参数，结果只会一样。
2. **只有 BAD_RESULT_FORMAT 丢结果，且丢在打数据标签之前。** 结构不符的结果既不能当
   数据喂给模型，也不能让它污染会话标签。
3. **分类只看网关的 final_reason / result，不看工具名。** 增删工具不需要改这里；
   反过来，这里一旦按工具名特判，就说明上面那条约束被破坏了。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from app.config import settings

INVALID_ARGS = "INVALID_ARGS"
TIMEOUT = "TIMEOUT"
PERMISSION_DENIED = "PERMISSION_DENIED"
BAD_RESULT_FORMAT = "BAD_RESULT_FORMAT"
BUSINESS_ERROR = "BUSINESS_ERROR"

KINDS: tuple[str, ...] = (
    INVALID_ARGS,
    TIMEOUT,
    PERMISSION_DENIED,
    BAD_RESULT_FORMAT,
    BUSINESS_ERROR,
)

# 超时 / 工具不可用：理由码统一走这几个词。
#   sandbox 里执行器抛 TimeoutError → G5_SANDBOX_FAIL:EXECUTION_ERROR:TimeoutError
#   MCP stdio 传输超时            → G5_SANDBOX_FAIL:EXECUTION_ERROR:MCPTransportError
#   工具进程不可用                → G3/G5 里的 TOOL_UNAVAILABLE
_TIMEOUT_MARKERS: tuple[str, ...] = (
    "timeout",
    "timed_out",
    "mcp_transporterror",
    "tool_unavailable",
)

_TYPE_CHECKS: dict[str, Callable[[Any], bool]] = {
    "str": lambda v: isinstance(v, str),
    "int": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "float": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "bool": lambda v: isinstance(v, bool),
    "list": lambda v: isinstance(v, list),
    "dict": lambda v: isinstance(v, dict),
}


@dataclass(frozen=True)
class Failure:
    """一次工具调用失败的分类结果。

    reason_code 进 trace / 审计，kind 用于分支处置；两者都有，是为了让
    “同一种处置”和“具体原因”解耦：排障看 reason_code，改策略看 kind。
    """

    kind: str
    reason_code: str
    detail: str = ""
    retryable: bool = False
    max_retries: int = 0
    max_replans: int = 0
    drop_result: bool = False
    # 回注给规划器的观察内容（DATA，不是指令）
    feedback: dict = field(default_factory=dict)


def check_output_shape(result: Any, output_schema: dict | None) -> str | None:
    """按 Server 声明的 output_schema 检查结果形状；返回问题描述或 None。

    只查“声明过的字段在、类型对”，多出来的字段放行：工具可以有契约之外的
    调试字段，真要扩契约得改 ToolSpec，那样 G3 的 output_schema_hash 会变。
    """
    if not isinstance(result, dict):
        return f"RESULT_NOT_DICT:{type(result).__name__}"

    problems: list[str] = []
    for key, expected in (output_schema or {}).items():
        if key not in result:
            problems.append(f"MISSING_FIELD:{key}")
            continue
        check = _TYPE_CHECKS.get(str(expected))
        if check is not None and not check(result[key]):
            problems.append(f"WRONG_TYPE:{key}")
    return ",".join(problems) or None


def _denied(gw_resp: Any) -> Failure:
    """网关拒绝时的分类：参数 / 超时 / 结果安全 / 其余一律算权限。"""
    reason = str(getattr(gw_resp, "final_reason", "") or "DENIED")
    lowered = reason.lower()

    if "INVALID_ARGUMENTS" in reason:
        problems = reason.split("INVALID_ARGUMENTS:", 1)[-1]
        return Failure(
            kind=INVALID_ARGS,
            reason_code=f"INVALID_ARGS:{problems}"[:128],
            detail=f"工具参数不符合 input_schema：{problems}",
            max_replans=max(int(settings.agent_invalid_args_replans), 0),
            feedback={
                "error": "invalid_arguments",
                "schema_error": problems,
            },
        )

    if any(marker in lowered for marker in _TIMEOUT_MARKERS):
        return Failure(
            kind=TIMEOUT,
            reason_code=f"TIMEOUT:{reason}"[:128],
            detail=f"工具调用超时或不可用：{reason}",
            retryable=True,
            max_retries=max(int(settings.agent_tool_retry_max), 0),
            feedback={"error": "tool_unavailable", "reason": reason},
        )

    if "RESULT_GUARD_FAIL" in reason:
        # 结果已经进了网关结果校验并被判不安全：丢弃，不重试（重试等于再撞一次）
        return Failure(
            kind=BAD_RESULT_FORMAT,
            reason_code=f"BAD_RESULT_FORMAT:{reason}"[:128],
            detail=f"工具结果未通过 Result Guard：{reason}",
            drop_result=True,
            feedback={"error": "result_dropped", "reason": reason},
        )

    # G3 指纹/版本/哈希不符、G4 策略拒绝、G5 审批缺失：都是“结论”，不是“错误”
    return Failure(
        kind=PERMISSION_DENIED,
        reason_code=f"PERMISSION_DENIED:{reason}"[:128],
        detail=f"调用被拒绝：{reason}",
        feedback={"error": "permission_denied", "reason": reason},
    )


def classify(
    gw_resp: Any,
    *,
    tool_name: str = "",
    output_schema: dict | None = None,
) -> Failure | None:
    """把一次网关调用归类。返回 None 表示这一步成功且结果可用。"""
    if not getattr(gw_resp, "allowed", False):
        return _denied(gw_resp)

    result = getattr(gw_resp, "result", None)

    # 工具自己返回的业务错误（含“越权伪装成 not_found”）：这是事实，不是异常
    if isinstance(result, dict) and result.get("error"):
        code = str(result.get("error"))[:64]
        return Failure(
            kind=BUSINESS_ERROR,
            reason_code=f"BUSINESS_ERROR:{code}"[:128],
            detail=f"{tool_name or '工具'} 返回业务错误：{code}",
            feedback={"error": code},
        )

    problem = check_output_shape(result, output_schema)
    if problem:
        return Failure(
            kind=BAD_RESULT_FORMAT,
            reason_code=f"BAD_RESULT_FORMAT:{problem}"[:128],
            detail=f"{tool_name or '工具'} 的返回不符合 output_schema：{problem}",
            drop_result=True,
            feedback={"error": "result_dropped", "reason": problem},
        )

    return None


def _sleep(seconds: float) -> None:
    """可被测试替换的等待；<=0 不真等。"""
    if seconds > 0:
        time.sleep(seconds)


def call_with_retries(
    call: Callable[[], Any],
    *,
    tool_name: str = "",
    output_schema: dict | None = None,
    on_attempt: Callable[[int, Any, Failure | None], None] | None = None,
    on_retry: Callable[[int, Failure, int], None] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> tuple[Any, Failure | None, int]:
    """执行一次工具调用；只对可重试的失败（超时）做有限次指数退避重试。

    返回 (最后一次网关响应, 最终失败分类或 None, 实际尝试次数)。
    每次尝试都通过 on_attempt 回调，调用方据此写 trace——重试必须留在
    timeline 上，否则“为什么这一步花了 12 秒”就查不出来。
    """
    sleep = sleep or _sleep
    base_delay_ms = max(int(settings.agent_tool_retry_base_delay_ms), 0)
    attempts = 0

    while True:
        resp = call()
        failure = classify(resp, tool_name=tool_name, output_schema=output_schema)
        attempts += 1
        if on_attempt is not None:
            on_attempt(attempts, resp, failure)

        if failure is None or not failure.retryable or attempts > failure.max_retries:
            return resp, failure, attempts

        delay_ms = base_delay_ms * (2 ** (attempts - 1))
        if on_retry is not None:
            on_retry(attempts, failure, delay_ms)
        sleep(delay_ms / 1000.0)
