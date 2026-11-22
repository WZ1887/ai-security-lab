"""运行轨迹（run / step）的落库、脱敏与查询权限。"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.main import app
from app.mcp_guard.registry.sync import sync_from_servers
from app.models.base import Base
from app.models.db import get_db
from app.models.trace import AgentRun, AgentStep
from app.security import users
from app.security.principal import Principal, get_principal
from app.tracing.recorder import TraceRecorder, summarize_arguments


@pytest.fixture()
def trace_db():
    # TestClient 在别的线程里跑，内存库必须共享同一连接
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        yield db, Session
    finally:
        db.close()
        app.dependency_overrides.clear()


def _client(Session, principal: Principal) -> TestClient:
    def _get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[get_principal] = lambda: principal
    return TestClient(app)


def test_recorder_persists_run_and_steps(trace_db):
    db, _Session = trace_db
    rec = TraceRecorder(
        db, session_id="sess_1", user_id="u1", tenant_id="t1", agent_id="a1"
    )
    rec.start()
    rec.step("plan", tool_name="get_order", result_code="OK", latency_ms=12)
    rec.step(
        "tool",
        tool_name="get_order",
        arguments={"order_id": "10023"},
        result_code="OK",
        latency_ms=16,
    )
    rec.step("final", result_code="OK", latency_ms=30)
    rec.finish("succeeded")

    run = db.get(AgentRun, rec.run_id)
    assert run is not None
    assert run.status == "succeeded"
    assert run.finished_at is not None

    steps = (
        db.query(AgentStep)
        .filter(AgentStep.run_id == rec.run_id)
        .order_by(AgentStep.idx)
        .all()
    )
    assert [s.type for s in steps] == ["plan", "tool", "final"]
    assert [s.idx for s in steps] == [0, 1, 2]
    # 参数只存形状，不落原文
    assert steps[1].args_json == '{"order_id": "<str:5>"}'
    assert "10023" not in (steps[1].args_json or "")


def test_finish_error_records_message(trace_db):
    db, _Session = trace_db
    rec = TraceRecorder(db, session_id="sess_e", user_id="u1", tenant_id="t1")
    rec.start()
    rec.finish("error", error="boom")

    run = db.get(AgentRun, rec.run_id)
    assert run.status == "error"
    assert run.error == "boom"


def test_summarize_arguments_hides_values():
    summary = summarize_arguments(
        {"phone": "13812345678", "amount": 199.0, "ok": True, "nested": {"a": 1}}
    )
    assert '"phone": "<str:11>"' in summary
    assert "13812345678" not in summary
    assert '"amount": 199.0' in summary
    assert '"nested": "<dict>"' in summary


def test_api_run_detail_and_tenant_isolation(trace_db):
    db, Session = trace_db
    rec = TraceRecorder(db, session_id="sess_api", user_id="u1", tenant_id="t1")
    rec.start()
    rec.step("plan", tool_name="get_order", result_code="OK", latency_ms=5)
    rec.finish("succeeded")

    client = _client(
        Session, Principal(user_id="u1", tenant_id="t1", roles=("cs_agent",))
    )
    resp = client.get(f"/api/runs/{rec.run_id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "succeeded"
    assert len(body["steps"]) == 1

    # 换租户：404，不泄露存在性
    app.dependency_overrides[get_principal] = lambda: Principal(
        user_id="u1", tenant_id="t2", roles=("cs_agent",)
    )
    assert client.get(f"/api/runs/{rec.run_id}").status_code == 404


def test_chat_writes_trace_and_run_is_queryable(monkeypatch):
    """端到端：登录 → /api/chat → run_id → GET /api/runs/{id} 能看到 plan/tool/final。"""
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

    monkeypatch.setattr(settings, "demo_mode", True)

    def _get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides.pop(get_principal, None)

    client = TestClient(app)
    login = client.post(
        "/api/auth/login",
        json={"email": "cs01@example.com", "password": "Demo1234!"},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    chat = client.post(
        "/api/chat",
        json={"session_id": "sess_trace_e2e", "user_input": "帮我查一下订单 #10023"},
        headers=headers,
    )
    assert chat.status_code == 200, chat.text
    body = chat.json()
    assert body["run_id"]
    assert body["tool_name"] == "get_order"

    detail = client.get(f"/api/runs/{body['run_id']}", headers=headers)
    assert detail.status_code == 200, detail.text
    data = detail.json()
    assert data["status"] == "succeeded"
    types = [step["type"] for step in data["steps"]]
    assert "plan" in types
    assert "tool" in types
    assert "final" in types

    app.dependency_overrides.clear()


def test_trace_page_is_served():
    client = TestClient(app)
    resp = client.get("/trace.html")
    assert resp.status_code == 200
    assert "Run Trace" in resp.text


def test_api_list_filters_by_user_unless_privileged(trace_db):
    db, Session = trace_db
    for user, session_id in (("u1", "s1"), ("u2", "s2")):
        rec = TraceRecorder(db, session_id=session_id, user_id=user, tenant_id="t1")
        rec.start()
        rec.step("final", result_code="OK")
        rec.finish("succeeded")

    client = _client(
        Session, Principal(user_id="u1", tenant_id="t1", roles=("cs_agent",))
    )
    own = client.get("/api/runs?limit=10").json()
    assert len(own) == 1
    assert own[0]["user_id"] == "u1"

    # admin 可看本租户全部
    app.dependency_overrides[get_principal] = lambda: Principal(
        user_id="admin", tenant_id="t1", roles=("admin",)
    )
    all_runs = client.get("/api/runs?limit=10").json()
    assert len(all_runs) == 2
