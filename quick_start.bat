@echo off
REM CleanFlow 快速启动脚本
REM 自动检查环境并启动应用

echo ========================================
echo CleanFlow 快速启动
echo ========================================
echo.

REM 检查虚拟环境
if not exist ".venv\Scripts\python.exe" (
    echo [错误] 虚拟环境不存在
    echo 请先运行: python -m venv .venv
    echo 然后运行: .venv\Scripts\pip install -r requirements.txt
    pause
    exit /b 1
)

REM 检查前端构建
if not exist "frontend\dist\index.html" (
    echo [警告] 前端未构建
    echo 正在构建前端...
    cd frontend
    call npm install
    call npm run build
    cd ..
    echo.
)

REM 运行安全检查
echo [检查] 运行安全检查...
.venv\Scripts\python.exe scripts\check_security.py
if errorlevel 1 (
    echo.
    echo [错误] 安全检查失败，请修复问题后重试
    pause
    exit /b 1
)
echo.

REM 启动应用
echo [启动] 正在启动 CleanFlow...
echo.
.venv\Scripts\python.exe app.py

pause
