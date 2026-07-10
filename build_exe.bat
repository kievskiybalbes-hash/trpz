@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

echo [IS-MalwareLab] Building EXE via PyInstaller...

set "PYTHON_EXE=python"
if exist "venv\Scripts\python.exe" (
    set "PYTHON_EXE=venv\Scripts\python.exe"
)

"%PYTHON_EXE%" -m PyInstaller --version >nul 2>&1
if errorlevel 1 (
    echo PyInstaller not found. Installing/upgrading it now...
    "%PYTHON_EXE%" -m pip install --upgrade pip setuptools wheel
    if errorlevel 1 (
        echo Failed to prepare pip tooling.
        pause
        exit /b 1
    )
    "%PYTHON_EXE%" -m pip install --upgrade pyinstaller
    if errorlevel 1 (
        echo Failed to install PyInstaller.
        pause
        exit /b 1
    )
)

"%PYTHON_EXE%" -m PyInstaller --noconfirm --clean "FileParserDesktopOneFile.spec"

if errorlevel 1 (
    echo EXE build failed.
    pause
    exit /b 1
)

if not exist "dist\IS-MalwareLab.exe" (
    echo Build finished, but dist\IS-MalwareLab.exe was not found.
    pause
    exit /b 1
)

echo EXE build completed successfully.
echo EXE location: %CD%\dist\IS-MalwareLab.exe
pause
endlocal
