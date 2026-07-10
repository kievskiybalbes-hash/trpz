@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

echo [IS-MalwareLab] Starting server...
set "APP_DATA_DIR=%LOCALAPPDATA%\IS-MalwareLab"
set "DATABASE_DIR=%APP_DATA_DIR%\database"
set "DATABASE_URL_FILE=%DATABASE_DIR%\database_url.txt"

if not "%DATABASE_URL%"=="" (
    echo DB source: DATABASE_URL environment variable.
) else if exist "%DATABASE_URL_FILE%" (
    echo DB source: %DATABASE_URL_FILE% file.
) else (
    echo DATABASE_URL not found in environment or %DATABASE_URL_FILE%.
    echo Server will run with local SQLite database.
)

if exist "venv\Scripts\python.exe" (
    "venv\Scripts\python.exe" "server.py"
) else (
    echo venv not found. Using system python.
    python "server.py"
)

pause
endlocal
