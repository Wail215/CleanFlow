@echo off
echo ==== Rebuilding Frontend ====
cd frontend
call npm run build
cd ..
echo ==== Starting CleanFlow ====
call .\run_no_build.bat
