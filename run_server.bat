@echo off
chcp 65001 >nul
cd /d "%~dp0"

if "%DATABASE_URL%"=="" (
    echo DATABASE_URL is not set.
    echo Run setup_database_url.bat once and paste your Neon connection string.
    echo.
    pause
    exit /b 1
)

if exist "venv\Scripts\python.exe" (
    "venv\Scripts\python.exe" "server.py"
) else (
    python "server.py"
)

pause
