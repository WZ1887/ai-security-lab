"""真实 MCP（stdio）运行时：客户端 + 演示 Server。

这里先只把**无状态、无需数据库**的三个工具搬上真实 MCP 传输：
`get_order` / `search_knowledge` / `send_email`。
`transfer_funds` 与 `save_memory` 暂时留在本地传输——它们要么需要
审批上下文，要么需要数据库会话，等“身份如何可信地传给 MCP Server”
设计清楚后再迁，避免为了协议而协议。

用法：
    from app.mcp_runtime.client import call_tool
    result = call_tool("get_order", {"order_id": "10023"})
"""

MCP_TOOL_NAMES: tuple[str, ...] = (
    "get_order",
    "search_knowledge",
    "send_email",
)
