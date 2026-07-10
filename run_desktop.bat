@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

echo [IS-MalwareLab] Starting desktop app...

if exist "venv\Scripts\pythonw.exe" (
    echo Using Python from venv.
    start "" "venv\Scripts\pythonw.exe" "desktop_app.py"
) else (
    echo venv not found. Using system pythonw.
    start "" pythonw "desktop_app.py"
)

endlocal
