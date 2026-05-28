@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo Paste your Neon DATABASE_URL and press Enter.
echo It must start with postgresql://
echo.
set /p DATABASE_URL_VALUE=DATABASE_URL: 

if "%DATABASE_URL_VALUE%"=="" (
    echo DATABASE_URL was not entered.
    pause
    exit /b 1
)

setx DATABASE_URL "%DATABASE_URL_VALUE%"
> "database_url.txt" <nul set /p "=%DATABASE_URL_VALUE%"

echo.
echo DATABASE_URL was saved for your Windows user.
echo It was also saved to database_url.txt next to the application.
echo Close old server/client windows and start them again.
echo.
pause
