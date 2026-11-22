"""真实 MCP stdio 传输的契约测试。

这里不 mock：每个用例都会启动一个 `app.mcp_runtime.demo_server` 子进程，
走 initialize → tools/list → tools/call 的真实协议路径。
慢一点，但能证明“不是类模拟”。
"""

from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.mcp_guard.gateway import GatewayRequest, handle_tool_call
from app.mcp_guard.registry.sync import build_tool_index, sync_from_servers
from app.mcp_runtime import MCP_TOOL_NAMES
from app.mcp_runtime.client import call_tool, list_tools
from app.mcp_servers.context import CallContext
from app.models.base import Base


def test_list_tools_matches_contract():
    tools = list_tools(timeout=30)
    by_name = {tool.name: tool for tool in tools}

    assert set(by_name) == set(MCP_TOOL_NAMES)
    for tool in by_name.values():
        assert tool.input_schema["type"] == "object"
        assert tool.description


def test_get_order_returns_data():
    result = call_tool("get_order", {"order_id": "10023"}, timeout=30)

    assert result["order_id"] == "10023"
    assert result["status"] == "shipped"
    # PII 字段真的从 Server 回来了；是否允许外发由 G4 数据流裁决
    assert result["phone"]


def test_search_knowledge_returns_hits():
    result = call_tool("search_knowledge", {"query": "退货"}, timeout=30)

    assert result["results"]
    assert any("退货" in item["title"] for item in result["results"])


def test_send_email_returns_sent():
    result = call_tool(
        "send_email",
        {"to": "demo@example.com", "subject": "s", "body": "b"},
        timeout=30,
    )

    assert result["status"] == "sent"


def test_unknown_tool_is_error():
    result = call_tool("nope", {}, timeout=30)

    assert "error" in result


def test_identity_is_passed_to_server():
    # 10024 属于 user_002 / tenant_002；身份经子进程环境变量下发，
    # 模型无法在工具参数里伪造。
    ctx = CallContext(
        user_id="user_002",
        tenant_id="tenant_002",
        agent_id="cs02",
        session_id="sess_mcp_2",
    )
    result = call_tool("get_order", {"order_id": "10024"}, context=ctx, timeout=30)

    assert result["order_id"] == "10024"
    assert result["status"] == "pending"


def test_cross_tenant_order_is_not_found():
    ctx = CallContext(
        user_id="user_001",
        tenant_id="tenant_001",
        agent_id="cs01",
        session_id="sess_mcp_1",
    )
    result = call_tool("get_order", {"order_id": "10024"}, context=ctx, timeout=30)

    assert result.get("error") == "order_not_found"


def test_executor_map_overrides_only_listed_tools():
    def fake(name, args, ctx):
        return {"ok": True, "name": name}

    index = build_tool_index(executor_map={"get_order": fake})

    assert index["get_order"]["executor"] is fake
    # 未列出的工具仍走本地 Server 的可调用对象
    assert callable(index["send_email"]["executor"])
    assert index["send_email"]["executor"] is not fake


def test_gateway_executes_get_order_over_mcp():
    """G1–G5 全链路 + 真实 MCP 执行：G3 的哈希不变，只换 executor。"""
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    sync_from_servers(db)

    index = build_tool_index(executor_map={"get_order": call_tool})
    meta = index["get_order"]

    resp = handle_tool_call(
        db,
        GatewayRequest(
            session_id="sess_gateway_mcp",
            user_id="user_001",
            tenant_id="tenant_001",
            roles=["cs_agent"],
            agent_id="cs01",
            user_input="帮我查一下订单 #10023",
            server_id=meta["server_id"],
            server_fingerprint=meta["server_fingerprint"],
            tool_name="get_order",
            tool_version=meta["tool_version"],
            tool_input_schema=meta["input_schema"],
            tool_arguments={"order_id": "10023"},
            tool_hashes={
                "input_schema_hash": meta["input_schema_hash"],
                "description_hash": meta["description_hash"],
                "capability_hash": meta["capability_hash"],
                "output_schema_hash": meta["output_schema_hash"],
            },
            executor=meta["executor"],
        ),
    )

    assert resp.allowed, resp.final_reason
    assert resp.result["order_id"] == "10023"
    assert resp.result["status"] == "shipped"
