@echo off
setlocal
title CleanFlow
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" goto missing_venv

echo Starting CleanFlow...
"%~dp0.venv\Scripts\python.exe" "%~dp0app.py"
if errorlevel 1 goto failed
exit /b 0

:missing_venv
echo ERROR: .venv\Scripts\python.exe was not found.
echo Run: python -m venv .venv
pause
exit /b 1

:failed
echo CleanFlow exited with code %errorlevel%.
pause
exit /b %errorlevel%
