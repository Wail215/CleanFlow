@echo off
cd /d "%~dp0"
echo Starting Vite dev server...
start "Vite" cmd /k "cd frontend && npm run dev"
timeout /t 3 /nobreak >nul
echo Starting CleanFlow in dev mode...
.venv\Scripts\python.exe app.py --dev
