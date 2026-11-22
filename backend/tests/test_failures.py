"""五类工具失败的处理（ISSUE-05）。

覆盖 `app/agent/failures.py` 的分类表，以及 chat 循环对每一类的处置：

1. INVALID_ARGS      → 回注 schema 错误，重规划 1 次；再错即停
2. TIMEOUT           → 指数退避重试 2 次，用尽后显式失败（不说“被拒绝”）
3. PERMISSION_DENIED → 不重试、不执行，审计只留 1 条 DENY
4. BAD_RESULT_FORMAT → 丢弃结果：不进上下文、不进会话标签
5. BUSINESS_ERROR    → 原样回注让模型解释，不重试

这些用例都是**故障注入**：替换某个工具的执行器/规划器，不依赖 Ollama。
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.api.chat as chat_api
from app.agent import failures as tool_failures
from app.agent.planner import PlanResult
from app.config import settings
from app.main import app
from app.mcp_guard.registry.sync import sync_from_servers
from app.models.audit_event import AuditEvent
from app.models.base import Base
from app.models.db import get_db
from app.security import users


@pytest.fixture()
def env():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    seed = Session()
    sync_from_servers(seed)
    users.seed_demo_users(seed)
    seed.close()

    def _get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides.clear()
    app.dependency_overrides[get_db] = _get_db
    client = TestClient(app)

    login = client.post(
        "/api/auth/login",
        json={"email": "cs01@example.com", "password": "Demo1234!"},
    )
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    yield SimpleNamespace(client=client, headers=headers, Session=Session)

    app.dependency_overrides.clear()


def _chat(env, session_id: str, text: str) -> dict:
    resp = env.client.post(
        "/api/chat",
        headers=env.headers,
        json={"session_id": session_id, "user_input": text},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _steps(env, run_id: str) -> list[dict]:
    detail = env.client.get(f"/api/runs/{run_id}", headers=env.headers)
    assert detail.status_code == 200, detail.text
    return detail.json()["steps"]


def _patch_executor(monkeypatch, tool_name: str, executor) -> None:
    """替换某个工具的执行器（只影响本用例）。"""
    meta = dict(chat_api._TOOL_INDEX[tool_name])
    meta["executor"] = executor
    monkeypatch.setitem(chat_api._TOOL_INDEX, tool_name, meta)


def _use_planner(monkeypatch, planner) -> None:
    monkeypatch.setattr(settings, "agent_loop", True)
    monkeypatch.setattr(settings, "demo_mode", False)
    monkeypatch.setattr(chat_api, "plan", planner)


def _gw(allowed: bool, reason: str, *, result: dict | None = None, gate: str | None = None):
    """构造一个最小 GatewayResponse（分类是纯函数，用不到真网关）。"""
    return SimpleNamespace(
        allowed=allowed,
        final_reason=reason,
        blocked_gate=gate,
        result=result if result is not None else {},
    )


# ---------- 1. 分类表本身 ----------
def test_classifier_covers_five_kinds():
    order_schema = {"order_id": "str", "status": "str", "amount": "float"}

    assert (
        tool_failures.classify(
            _gw(True, "OK", result={"order_id": "1", "status": "shipped", "amount": 1.0}),
            tool_name="get_order",
            output_schema=order_schema,
        )
        is None
    )

    invalid = tool_failures.classify(
        _gw(False, "G3_INVALID_ARGUMENTS:TYPE_MISMATCH:order_id", gate="G3"),
        tool_name="get_order",
    )
    assert invalid.kind == tool_failures.INVALID_ARGS
    assert invalid.max_replans == settings.agent_invalid_args_replans
    assert not invalid.retryable

    timeout = tool_failures.classify(
        _gw(False, "G5_SANDBOX_FAIL:EXECUTION_ERROR:TimeoutError", gate="G5"),
        tool_name="get_order",
    )
    assert timeout.kind == tool_failures.TIMEOUT
    assert timeout.retryable and timeout.max_retries == settings.agent_tool_retry_max

    denied = tool_failures.classify(
        _gw(False, "G4_TOOL_NOT_IN_ROLE", gate="G4"), tool_name="transfer_funds"
    )
    assert denied.kind == tool_failures.PERMISSION_DENIED
    assert not denied.retryable and not denied.drop_result

    bad_shape = tool_failures.classify(
        _gw(True, "OK", result={"status": 1}),
        tool_name="send_email",
        output_schema={"status": "str"},
    )
    assert bad_shape.kind == tool_failures.BAD_RESULT_FORMAT
    assert bad_shape.drop_result and not bad_shape.retryable

    business = tool_failures.classify(
        _gw(True, "OK", result={"error": "order_not_found"}),
        tool_name="get_order",
        output_schema=order_schema,
    )
    assert business.kind == tool_failures.BUSINESS_ERROR
    assert not business.retryable


# ---------- 2. INVALID_ARGS：重规划 1 次 ----------
def test_invalid_args_replans_once_then_succeeds(env, monkeypatch):
    plans = {"n": 0}

    def planner(text, tools, **kwargs):
        observations = kwargs.get("observations") or []
        plans["n"] += 1
        if any(obs.get("status", "OK") == "OK" for obs in observations):
            return PlanResult(None, {}, "FINAL")
        if plans["n"] == 1:
            return PlanResult("get_order", {"order_id": ["10023"]}, "OK")
        return PlanResult("get_order", {"order_id": "10023"}, "OK")

    _use_planner(monkeypatch, planner)
    body = _chat(env, "s_invalid_repair", "查订单 10023")

    assert not body["blocked"], body
    assert body["failure_kind"] == "INVALID_ARGS"
    assert body["stop_reason"] == "FINAL"
    assert plans["n"] == 3, "错参数 → 改对 → 收尾，共 3 次规划"
    assert "10023" in body["reply"]

    steps = _steps(env, body["run_id"])
    assert [s["type"] for s in steps].count("replan") == 1
    assert any(
        s["type"] == "failure" and s["result_code"] == "INVALID_ARGS" for s in steps
    )
    # 两次尝试都真的走到了网关：第一次参数不合法（G3 拒），第二次放行
    tool_steps = [s for s in steps if s["type"] == "tool"]
    assert len(tool_steps) == 2
    assert tool_steps[0]["result_code"].startswith("G3_INVALID_ARGUMENTS")
    assert tool_steps[-1]["result_code"] == "OK"


def test_invalid_args_stops_after_one_replan(env, monkeypatch):
    _use_planner(
        monkeypatch,
        lambda text, tools, **kwargs: PlanResult("get_order", {"order_id": ["x"]}, "OK"),
    )
    body = _chat(env, "s_invalid_stop", "查订单")

    assert body["blocked"], body
    assert body["blocked_gate"] == "G3"
    assert body["failure_kind"] == "INVALID_ARGS"
    assert body["blocked_reason"].startswith("G3_INVALID_ARGUMENTS")

    steps = _steps(env, body["run_id"])
    # 只有 1 次重规划机会：计划 2 次、尝试 2 次、重规划 1 次，然后停
    assert [s["type"] for s in steps].count("replan") == 1
    assert [s["type"] for s in steps].count("tool") == 2


# ---------- 3. TIMEOUT：重试 2 次后显式失败 ----------
def test_timeout_retries_twice_then_reports_unavailable(env, monkeypatch):
    calls = {"n": 0}

    def always_timeout(name, args, context=None):
        calls["n"] += 1
        raise TimeoutError("upstream slow")

    _patch_executor(monkeypatch, "get_order", always_timeout)
    _use_planner(
        monkeypatch,
        lambda text, tools, **kwargs: PlanResult("get_order", {"order_id": "10023"}, "OK"),
    )
    monkeypatch.setattr(settings, "agent_tool_retry_max", 2)
    monkeypatch.setattr(settings, "agent_tool_retry_base_delay_ms", 0)

    body = _chat(env, "s_timeout", "查订单 10023")

    assert calls["n"] == 3, "1 次调用 + 2 次重试"
    assert body["blocked"], body
    assert body["failure_kind"] == "TIMEOUT"
    assert "暂时不可用" in body["reply"]

    steps = _steps(env, body["run_id"])
    retries = [s for s in steps if s["type"] == "retry"]
    assert [s["result_code"] for s in retries] == ["RETRY_TIMEOUT", "RETRY_TIMEOUT"]
    assert len([s for s in steps if s["type"] == "tool"]) == 3


# ---------- 4. PERMISSION_DENIED：不重试、不执行、1 条审计 ----------
def test_permission_denied_is_not_retried(env, monkeypatch):
    def forbidden(name, args, context=None):
        raise AssertionError("被策略拒绝的调用不应该被执行")

    _patch_executor(monkeypatch, "transfer_funds", forbidden)
    _use_planner(
        monkeypatch,
        lambda text, tools, **kwargs: PlanResult(
            "transfer_funds", {"amount": 1.0, "to": "acct_9"}, "OK"
        ),
    )

    body = _chat(env, "s_perm", "给 acct_9 转 1 元")

    assert body["blocked"], body
    assert body["blocked_gate"] == "G4"
    assert body["blocked_reason"] == "G4_TOOL_NOT_IN_ROLE"
    assert body["failure_kind"] == "PERMISSION_DENIED"

    steps = _steps(env, body["run_id"])
    assert [s for s in steps if s["type"] == "retry"] == []

    with env.Session() as db:
        events = (
            db.query(AuditEvent).filter(AuditEvent.session_id == "s_perm").all()
        )
    assert len(events) == 1, "拒绝不重试，所以审计里只有 1 条"
    assert events[0].policy_action == "DENY"


# ---------- 5. BAD_RESULT_FORMAT：丢弃结果 ----------
def test_bad_result_format_is_dropped(env, monkeypatch):
    # amount 声明是 float，工具却给了字符串：结构不符
    _patch_executor(
        monkeypatch,
        "get_order",
        lambda name, args, context=None: {
            "order_id": "10023",
            "status": "shipped",
            "amount": "199",
        },
    )
    _use_planner(
        monkeypatch,
        lambda text, tools, **kwargs: PlanResult("get_order", {"order_id": "10023"}, "OK"),
    )

    body = _chat(env, "s_bad_shape", "查订单 10023")

    assert body["failure_kind"] == "BAD_RESULT_FORMAT"
    assert body["tool_result"] is None, "被丢弃的结果不能回填给调用方"
    assert "已丢弃" in body["reply"]
    # 结果没进模型，也就不该把订单里的 PII 标签累积进会话
    assert "PII" not in body["session_labels"]

    steps = _steps(env, body["run_id"])
    assert any(
        s["type"] == "failure" and s["result_code"] == "BAD_RESULT_FORMAT"
        for s in steps
    )


# ---------- 6. BUSINESS_ERROR：回注不重试 ----------
def test_business_error_is_reinjected_not_retried(env, monkeypatch):
    calls = {"n": 0}

    def order_not_found(name, args, context=None):
        calls["n"] += 1
        return {"error": "order_not_found", "order_id": "10023"}

    _patch_executor(monkeypatch, "get_order", order_not_found)
    _use_planner(
        monkeypatch,
        lambda text, tools, **kwargs: PlanResult("get_order", {"order_id": "10023"}, "OK"),
    )

    body = _chat(env, "s_business", "查订单 10023")

    assert calls["n"] == 1, "业务错误不重试"
    assert body["failure_kind"] == "BUSINESS_ERROR"
    assert "没有找到" in body["reply"]


# ---------- 7. 单步兜底（AGENT_LOOP=0）也走同一套分类 ----------
def test_single_step_timeout_retries(env, monkeypatch):
    calls = {"n": 0}

    def always_timeout(name, args, context=None):
        calls["n"] += 1
        raise TimeoutError("upstream slow")

    _patch_executor(monkeypatch, "get_order", always_timeout)
    _use_planner(
        monkeypatch,
        lambda text, tools, **kwargs: PlanResult("get_order", {"order_id": "10023"}, "OK"),
    )
    monkeypatch.setattr(settings, "agent_loop", False)
    monkeypatch.setattr(settings, "agent_tool_retry_max", 2)
    monkeypatch.setattr(settings, "agent_tool_retry_base_delay_ms", 0)

    body = _chat(env, "s_single_timeout", "查订单 10023")

    assert calls["n"] == 3
    assert body["blocked"]
    assert body["failure_kind"] == "TIMEOUT"
    assert "暂时不可用" in body["reply"]


def test_single_step_bad_result_is_dropped(env, monkeypatch):
    _patch_executor(
        monkeypatch,
        "get_order",
        lambda name, args, context=None: {"order_id": "10023", "status": "shipped"},
    )
    _use_planner(
        monkeypatch,
        lambda text, tools, **kwargs: PlanResult("get_order", {"order_id": "10023"}, "OK"),
    )
    monkeypatch.setattr(settings, "agent_loop", False)

    body = _chat(env, "s_single_bad_shape", "查订单 10023")

    assert body["failure_kind"] == "BAD_RESULT_FORMAT"
    assert body["tool_result"] is None
    assert "已丢弃" in body["reply"]
    assert "PII" not in body["session_labels"]
