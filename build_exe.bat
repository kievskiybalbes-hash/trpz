@echo off
cd /d "%~dp0"

if exist "venv\Scripts\python.exe" (
    "venv\Scripts\python.exe" -m PyInstaller --noconfirm "FileParserDesktopOneFile.spec"
) else (
    python -m PyInstaller --noconfirm "FileParserDesktopOneFile.spec"
)
