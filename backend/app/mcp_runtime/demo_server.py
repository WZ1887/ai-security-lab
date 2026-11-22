"""真实 MCP stdio Server（演示用）。

只暴露三个无状态工具：`get_order` / `search_knowledge` / `send_email`。
工具名、描述、参数 schema 直接来自本地 `ToolSpec`，不另写一份，
避免又出现“三处副本漂移”的老问题；差异只在传输层。

身份说明（重要）：
本 Server 用固定的演示身份 `user_001 / tenant_001` 执行工具，因为
stdio 传输没有额外的可信上下文通道。真实部署应把 Gateway 裁决后的
身份通过受控 side-channel（签名头 / 进程间上下文）传给 Server，
绝不能让模型在工具参数里自带身份。

启动：
    cd backend
    python -m app.mcp_runtime.demo_server
"""

from __future__ import annotations

import asyncio
import json
import os

import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from app.mcp_runtime import MCP_TOOL_NAMES
from app.mcp_runtime.json_schema import to_json_schema
from app.mcp_servers.context import CallContext
from app.mcp_servers.email_server import EmailServer
from app.mcp_servers.kb_server import KnowledgeServer
from app.mcp_servers.order_server import OrderServer

# 只构造无状态 Server；MemoryServer 需要数据库会话，暂不纳入。
_SERVERS = (OrderServer(), KnowledgeServer(), EmailServer())

_SPECS: dict[str, tuple[object, object]] = {}
for _server in _SERVERS:
    for _spec in _server.list_tools():
        if _spec.name in MCP_TOOL_NAMES:
            _SPECS[_spec.name] = (_server, _spec)

TOOLS: list[types.Tool] = [
    types.Tool(
        name=spec.name,
        description=spec.description,
        inputSchema=to_json_schema(spec.input_schema),
    )
    for _, spec in _SPECS.values()
]

def _demo_context() -> CallContext:
    """从 Gateway spawn 时写入的环境变量读取身份。

    默认值是 `user_001 / tenant_001`，方便直接 `python -m ...demo_server`
    手工调试；正常调用由 client 注入真实 Principal。
    """
    return CallContext(
        user_id=os.environ.get("MCP_DEMO_USER_ID", "user_001"),
        tenant_id=os.environ.get("MCP_DEMO_TENANT_ID", "tenant_001"),
        agent_id=os.environ.get("MCP_DEMO_AGENT_ID", "cs01"),
        session_id=os.environ.get("MCP_DEMO_SESSION_ID", "mcp-demo"),
    )


async def _list_tools(ctx, params) -> types.ListToolsResult:
    return types.ListToolsResult(tools=TOOLS)


async def _call_tool(ctx, params) -> types.CallToolResult:
    name = params.name
    item = _SPECS.get(name)
    if item is None:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=f"unknown_tool:{name}")],
            isError=True,
        )

    server, _spec = item
    arguments = params.arguments or {}
    result = server.call_tool(name, arguments, _demo_context())  # type: ignore[attr-defined]
    is_error = isinstance(result, dict) and "error" in result
    return types.CallToolResult(
        content=[
            types.TextContent(
                type="text",
                text=json.dumps(result, ensure_ascii=False, default=str),
            )
        ],
        structuredContent=result if isinstance(result, dict) else None,
        isError=is_error,
    )


async def _run() -> None:
    server = Server(
        "mcp-guard-demo",
        version="0.2.0",
        on_list_tools=_list_tools,
        on_call_tool=_call_tool,
    )
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def main() -> None:
    asyncio.run(_run())


if __name__ == "__main__":
    main()
