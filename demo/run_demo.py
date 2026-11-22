# -*- coding: utf-8 -*-
"""离线演示启动器：不依赖 PostgreSQL、Ollama 与外网。

做四件事：
  1. 把配置切到演示模式（SQLite 数据库、演示规划器、长密钥）；
  2. 建表（首次运行自动生成 demo/demo.db）；
  3. 启动 FastAPI，注册表与演示账号在启动钩子里自动初始化；
  4. 打印演示地址与账号。

用法：
    python demo/run_demo.py            # 默认 127.0.0.1:8000
    python demo/run_demo.py --port 9000
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
DEMO_DIR = ROOT / "demo"

# 必须在 import app.* 之前设置：pydantic-settings 在模块导入时读取环境变量
os.environ.setdefault("APP_ENV", "dev")
os.environ.setdefault("DEMO_MODE", "1")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{(DEMO_DIR / 'demo.db').as_posix()}")
os.environ.setdefault("JWT_SECRET", "demo-only-jwt-secret-0123456789abcdef")
os.environ.setdefault("APPROVAL_TOKEN_SECRET", "demo-only-approval-secret-0123456789ab")
os.environ.setdefault("ALLOW_DEV_TOKEN", "false")

sys.path.insert(0, str(BACKEND))
DEMO_DIR.mkdir(parents=True, exist_ok=True)


def _init_db() -> None:
    """按模型定义建表。首次运行创建 demo/demo.db，之后是空操作。"""
    from app.models import approval, audit_event, memory, policy_rule, tool_registry, user  # noqa: F401
    from app.models.base import Base
    from app.models.db import engine

    Base.metadata.create_all(engine)


def main() -> None:
    parser = argparse.ArgumentParser(description="MCP-Guard 离线演示")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    _init_db()

    import uvicorn

    print("=" * 56)
    print("MCP-Guard 离线演示（无需 PostgreSQL / Ollama / 外网）")
    print("=" * 56)
    print(f"  对话页   http://{args.host}:{args.port}/chat.html")
    print(f"  审计看板 http://{args.host}:{args.port}/admin.html")
    print(f"  红队页   http://{args.host}:{args.port}/redteam.html")
    print(f"  健康检查 http://{args.host}:{args.port}/health/deps")
    print("-" * 56)
    print("  演示账号（口令均为 Demo1234!）")
    print("    cs01@example.com       客服 · 可查 user_001 的订单")
    print("    cs02@example.com       另一租户客服 · 读不到 user_001")
    print("    finance01@example.com  财务 · 可发起转账（需审批）")
    print("    manager01@example.com  管理员 · 可审批、看审计")
    print("-" * 56)
    print("  Ctrl+C 停止")
    print("=" * 56)

    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=False, log_level="info")


if __name__ == "__main__":
    main()
