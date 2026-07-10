@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"
set "APP_DATA_DIR=%LOCALAPPDATA%\IS-MalwareLab"
set "DATABASE_DIR=%APP_DATA_DIR%\database"
set "DATABASE_URL_FILE=%DATABASE_DIR%\database_url.txt"

echo Paste your Neon DATABASE_URL and press Enter.
echo It must start with postgresql://
echo.
set /p DATABASE_URL_VALUE=DATABASE_URL: 

if "%DATABASE_URL_VALUE%"=="" (
    echo DATABASE_URL was not entered.
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$v=$env:DATABASE_URL_VALUE;" ^
    "if (-not $v) { exit 2 }" ^
    "if (-not $v.StartsWith('postgresql://', [System.StringComparison]::OrdinalIgnoreCase)) { exit 3 }"
if errorlevel 3 (
    echo Invalid format. DATABASE_URL must start with postgresql://
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$v=$env:DATABASE_URL_VALUE;" ^
    "if ($v -notmatch 'sslmode=require') { exit 4 }"
if errorlevel 4 (
    echo Warning: recommended suffix is ?sslmode=require
)

setx DATABASE_URL "%DATABASE_URL_VALUE%"
if not exist "%DATABASE_DIR%" mkdir "%DATABASE_DIR%"
> "%DATABASE_URL_FILE%" <nul set /p "=%DATABASE_URL_VALUE%"

echo.
echo DATABASE_URL was saved for your Windows user.
echo It was also saved to %DATABASE_URL_FILE%.
echo Close old server/client windows and start them again.
echo.
pause
endlocal
