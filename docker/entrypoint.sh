#!/bin/sh
# 容器入口：等数据库 → 建表（alembic）→ 起 uvicorn。
#
# 为什么不在 Dockerfile 里直接 CMD uvicorn：
# 表结构要先迁移，否则第一次启动时所有读写都会因为缺表失败；
# 而迁移必须等 Postgres 真的能连上（depends_on 的 healthcheck 只是必要条件，
# 这里再兜一次，避免 database is starting up 这类竞态）。
set -eu

cd /app/backend

echo "[entrypoint] 等待数据库…"
python - <<'PY'
import os
import time

from sqlalchemy import create_engine, text

url = os.environ.get("DATABASE_URL", "")
if not url:
    print("[entrypoint] DATABASE_URL 未设置，跳过等待")
    raise SystemExit(0)

deadline = time.time() + float(os.environ.get("DB_WAIT_SECONDS", "60"))
last = None
while time.time() < deadline:
    try:
        engine = create_engine(url, pool_pre_ping=True)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        print("[entrypoint] 数据库已就绪")
        raise SystemExit(0)
    except Exception as exc:  # noqa: BLE001
        last = exc
        time.sleep(1)
print(f"[entrypoint] 数据库在超时前仍不可用：{type(last).__name__}: {last}")
raise SystemExit(1)
PY

echo "[entrypoint] 应用迁移…"
alembic upgrade head

echo "[entrypoint] 启动 uvicorn"
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}"
