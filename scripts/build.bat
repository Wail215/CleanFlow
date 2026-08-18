@echo off
setlocal
cd /d "%~dp0.."

cd frontend
call npm install
call npm run build
if %errorlevel% neq 0 (
    echo Frontend build failed!
    pause
    exit /b 1
)

cd /d "%~dp0.."
call .venv\Scripts\python.exe -m PyInstaller CleanFlow.spec --clean --noconfirm
if %errorlevel% neq 0 (
    echo PyInstaller build failed!
    pause
    exit /b 1
)

echo Build OK: dist\CleanFlow.exe
pause
