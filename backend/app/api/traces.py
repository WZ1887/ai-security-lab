"""运行轨迹查询接口。

权限：
- 普通用户只能看自己的 run（代理场景按 resource_user_id）；
- admin / auditor / security_analyst 可看本租户全部；
- 跨租户一律 404，不泄露“存在但无权”。

不做“实时推送”：先给 REST + 前端轮询，等 Trace 稳定后再上 SSE。
"""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.models.db import get_db
from app.models.trace import AgentRun
from app.security.principal import Principal, get_principal

router = APIRouter(prefix="/api", tags=["runs"])

_VIEW_ALL_ROLES = {"admin", "auditor", "security_analyst"}


class RunStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    idx: int
    type: str
    tool_name: str | None = None
    args_json: str | None = None
    result_code: str | None = None
    latency_ms: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error: str | None = None


class RunSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    session_id: str
    user_id: str
    tenant_id: str
    agent_id: str
    task_type: str
    status: str
    started_at: datetime
    finished_at: datetime | None = None
    total_tokens: int = 0
    total_cost: float = 0.0
    error: str | None = None


class RunDetail(RunSummary):
    steps: list[RunStepOut] = []


def _can_view_all(principal: Principal) -> bool:
    return principal.has_any_role(_VIEW_ALL_ROLES)


@router.get("/runs", response_model=list[RunSummary])
def list_runs(
    session_id: str | None = None,
    limit: int = Query(20, ge=1, le=100),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    q = db.query(AgentRun).filter(AgentRun.tenant_id == principal.tenant_id)
    if not _can_view_all(principal):
        q = q.filter(AgentRun.user_id == principal.resource_user_id)
    if session_id:
        q = q.filter(AgentRun.session_id == session_id)
    return q.order_by(AgentRun.started_at.desc()).limit(limit).all()


@router.get("/runs/{run_id}", response_model=RunDetail)
def get_run(
    run_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    run = db.get(AgentRun, run_id)
    if run is None or run.tenant_id != principal.tenant_id:
        raise HTTPException(status_code=404, detail="run_not_found")
    if not _can_view_all(principal) and run.user_id != principal.resource_user_id:
        # 不区分“不存在”和“无权”，避免枚举
        raise HTTPException(status_code=404, detail="run_not_found")
    return run
