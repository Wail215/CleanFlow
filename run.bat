@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo ERROR: .venv not found
    pause
    exit /b 1
)
if not exist "frontend\dist\index.html" (
    echo Building frontend...
    cd frontend
    npm install
    npm run build
    cd ..
)
.venv\Scripts\python.exe app.py
if %errorlevel% neq 0 pause
