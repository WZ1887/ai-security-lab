"""运行轨迹记录器（best-effort）。

原则：**轨迹写失败不能影响业务请求**。
任何一步写库异常都只关闭记录器，不把异常抛给 chat 端点；
调用方拿到的是“少一条 trace”，不是 500。
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.trace import AgentRun, AgentStep


def summarize_arguments(arguments: dict | None) -> str | None:
    """只保留参数形状：键 + 类型/长度，不落原文。

    例：{"order_id": "<str:5>", "amount": 1000.0}
    这样既能定位“传了什么类型的参数”，又不会把手机号、地址、邮件正文写进轨迹。
    """
    if not isinstance(arguments, dict):
        return None

    summary: dict[str, Any] = {}
    for key, value in arguments.items():
        if isinstance(value, str):
            summary[key] = f"<str:{len(value)}>"
        elif isinstance(value, bool) or value is None:
            summary[key] = value
        elif isinstance(value, (int, float)):
            summary[key] = value
        else:
            summary[key] = f"<{type(value).__name__}>"
    return json.dumps(summary, ensure_ascii=False, default=str)


class TraceRecorder:
    def __init__(
        self,
        db: Session,
        *,
        session_id: str,
        user_id: str,
        tenant_id: str,
        agent_id: str = "",
        task_type: str = "chat",
    ) -> None:
        self.db = db
        self.run_id = str(uuid.uuid4())
        self.session_id = session_id
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.agent_id = agent_id or ""
        self.task_type = task_type
        self.enabled = True
        self._next_idx = 0

    # ---------- 生命周期 ----------
    def start(self) -> str:
        try:
            self.db.add(
                AgentRun(
                    id=self.run_id,
                    session_id=self.session_id,
                    user_id=self.user_id,
                    tenant_id=self.tenant_id,
                    agent_id=self.agent_id,
                    task_type=self.task_type,
                    status="running",
                    started_at=datetime.utcnow(),
                )
            )
            self.db.commit()
        except Exception:
            self._disable()
        return self.run_id

    def step(
        self,
        step_type: str,
        *,
        tool_name: str | None = None,
        arguments: dict | None = None,
        result_code: str | None = None,
        latency_ms: int = 0,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        error: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        try:
            self.db.add(
                AgentStep(
                    run_id=self.run_id,
                    idx=self._next_idx,
                    type=step_type,
                    tool_name=tool_name,
                    args_json=summarize_arguments(arguments),
                    result_code=(result_code or "")[:128] or None,
                    latency_ms=max(int(latency_ms or 0), 0),
                    prompt_tokens=max(int(prompt_tokens or 0), 0),
                    completion_tokens=max(int(completion_tokens or 0), 0),
                    error=(error or "")[:1000] or None,
                    created_at=datetime.utcnow(),
                )
            )
            self._next_idx += 1
            self.db.commit()
        except Exception:
            self._disable()

    def finish(
        self,
        status: str,
        *,
        error: str | None = None,
        total_tokens: int = 0,
        total_cost: float = 0.0,
    ) -> None:
        if not self.enabled:
            return
        try:
            run = self.db.get(AgentRun, self.run_id)
            if run is not None:
                run.status = status
                run.finished_at = datetime.utcnow()
                run.error = (error or "")[:1000] or None
                run.total_tokens = max(int(total_tokens or 0), 0)
                run.total_cost = max(float(total_cost or 0.0), 0.0)
            self.db.commit()
        except Exception:
            self._disable()

    def _disable(self) -> None:
        self.enabled = False
        try:
            self.db.rollback()
        except Exception:
            pass
