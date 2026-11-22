# syntax=docker/dockerfile:1
#
# 两个用途：
#   1. `docker compose up --build` 起完整栈（api + postgres，可选 redis）；
#   2. 单独 `docker build -t mcp-guard .` 跑离线演示（SQLite + 规则规划，不需要 Postgres / Ollama）。
#
# 几点取舍：
#   - 依赖先装、代码后拷：改业务代码不会让 200 MB 的依赖层失效；
#   - 非 root 运行（uid 10001）；
#   - requirements.txt 是本机完整快照，含 Windows-only 的 pywin32，装之前过滤掉。

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY backend/requirements.txt backend/requirements.txt
# pywin32 / pywin32-ctypes 之类的 Windows-only 包在 Linux 上装不上，直接剔掉
RUN grep -viE '^(pywin32|pywin32-ctypes|wmi|comtypes)([=<>!].*)?$' backend/requirements.txt > /tmp/requirements.linux.txt \
    && pip install -r /tmp/requirements.linux.txt

COPY backend/ backend/
COPY frontend/ frontend/
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod +x /usr/local/bin/entrypoint.sh \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin guard \
    && chown -R guard:guard /app

USER guard

EXPOSE 8000

# 用 python 自检，镜像里不必装 curl
HEALTHCHECK --interval=15s --timeout=3s --start-period=25s --retries=5 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
