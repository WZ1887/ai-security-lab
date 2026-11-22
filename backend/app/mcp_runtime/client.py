"""真实 MCP stdio 客户端（同步封装）。

每次调用启动一个 Server 子进程、initialize、call、退出。
优点：无状态、不会在 Web 进程里留下半死的会话；
代价：单次调用有进程启动开销（百毫秒级），演示与测试可接受。
生产上应换成常驻会话 + 连接池，或直接用 Streamable HTTP 传输。

注意：`asyncio.run` 不能在已有事件循环里调用；本模块只供同步的
FastAPI 端点与 pytest 使用。异步调用方请直接用 `mcp.ClientSession`。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from app.config import settings

BACKEND_DIR = Path(__file__).resolve().parents[2]


class MCPTransportError(RuntimeError):
    """传输层失败（进程起不来、超时、协议错误），与“工具业务错误”区分。"""


def _server_params(context: Any = None) -> StdioServerParameters:
    """每次调用启动一个 Server 子进程，身份通过子进程环境变量下发。

    这不是“把身份塞进工具参数”，模型无法伪造：环境变量由 Gateway
    进程在 spawn 时写入，模型只能看到工具 schema 里的字段。
    常驻 Server 应换成签名上下文/受控 side-channel，见 demo_server 说明。
    """
    env = os.environ.copy()
    env.setdefault("PYTHONPATH", str(BACKEND_DIR))
    if context is not None:
        env["MCP_DEMO_USER_ID"] = str(getattr(context, "user_id", "") or "")
        env["MCP_DEMO_TENANT_ID"] = str(getattr(context, "tenant_id", "") or "")
        env["MCP_DEMO_AGENT_ID"] = str(getattr(context, "agent_id", "") or "")
        env["MCP_DEMO_SESSION_ID"] = str(getattr(context, "session_id", "") or "")
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", settings.mcp_server_module],
        cwd=str(BACKEND_DIR),
        env=env,
    )


def _text_of(result: Any) -> str:
    parts: list[str] = []
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if text:
            parts.append(text)
    return "\n".join(parts)


def _to_dict(result: Any) -> dict:
    # 工具业务错误也带 structuredContent（例如 {"error": "order_not_found"}），
    # 原样返回，保持与本地 executor 的返回结构一致；只有协议层错误才包成字符串。
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        return structured

    if getattr(result, "is_error", False) or getattr(result, "isError", False):
        return {"error": f"mcp_tool_error:{_text_of(result)}"}

    text = _text_of(result)
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {"text": text}
    return parsed if isinstance(parsed, dict) else {"result": parsed}


async def _call_tool_async(name: str, arguments: dict, context: Any = None) -> Any:
    async with stdio_client(_server_params(context)) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.call_tool(name, arguments)


async def _list_tools_async() -> Any:
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.list_tools()


def call_tool(
    name: str,
    arguments: dict,
    context: Any = None,
    timeout: float | None = None,
) -> dict:
    """执行一次 MCP 工具调用。

    `context` 只为兼容 Gateway 的 executor 签名而接收；stdio 传输没有
    可信身份通道，演示 Server 用固定身份。真实身份传递见 demo_server 的说明。
    """
    timeout = settings.mcp_call_timeout_seconds if timeout is None else timeout
    try:
        result = asyncio.run(
            asyncio.wait_for(
                _call_tool_async(name, arguments, context), timeout=timeout
            )
        )
    except asyncio.TimeoutError as exc:
        raise MCPTransportError(f"mcp_timeout:{timeout}s") from exc
    except Exception as exc:  # noqa: BLE001 - 统一转成传输层错误，便于审计
        raise MCPTransportError(f"{type(exc).__name__}:{exc}") from exc
    return _to_dict(result)


def list_tools(timeout: float | None = None) -> list[Any]:
    """列出 Server 声明的工具（用于契约测试/调试）。"""
    timeout = settings.mcp_call_timeout_seconds if timeout is None else timeout
    try:
        result = asyncio.run(asyncio.wait_for(_list_tools_async(), timeout=timeout))
    except asyncio.TimeoutError as exc:
        raise MCPTransportError(f"mcp_timeout:{timeout}s") from exc
    except Exception as exc:  # noqa: BLE001
        raise MCPTransportError(f"{type(exc).__name__}:{exc}") from exc
    return list(getattr(result, "tools", []) or [])
