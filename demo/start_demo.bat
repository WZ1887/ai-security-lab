@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo 正在启动 MCP-Guard 离线演示……
echo.

if exist "..\.venv\Scripts\python.exe" (
    "..\.venv\Scripts\python.exe" run_demo.py
) else (
    echo [提示] 没找到 ..\.venv，改用系统 python。
    echo        若失败，请先执行：python -m venv .venv 并安装 backend\requirements.txt
    python run_demo.py
)

echo.
echo 服务已退出。按任意键关闭窗口。
pause >nul
