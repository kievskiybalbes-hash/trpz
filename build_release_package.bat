@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo Building IS-MalwareLab executable...
call build_exe.bat
if errorlevel 1 (
    echo Build failed.
    pause
    exit /b 1
)

if not exist "release" mkdir "release"

echo Creating release package...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ErrorActionPreference='Stop';" ^
    "$root=(Get-Location).Path;" ^
    "$stage=Join-Path $root 'release\package';" ^
    "$zip=Join-Path $root 'release\IS-MalwareLab.zip';" ^
    "if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force; }" ^
    "New-Item -ItemType Directory -Force -Path $stage | Out-Null;" ^
    "Copy-Item -LiteralPath (Join-Path $root 'dist\FileParserDesktopOneFile.exe') -Destination (Join-Path $stage 'FileParserDesktopOneFile.exe') -Force;" ^
    "Copy-Item -LiteralPath (Join-Path $root 'database_url.txt') -Destination (Join-Path $stage 'database_url.txt') -Force;" ^
    "Set-Content -LiteralPath (Join-Path $stage 'START.txt') -Encoding UTF8 -Value 'Run FileParserDesktopOneFile.exe to start IS-MalwareLab.';" ^
    "if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force; }" ^
    "Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force;"
if errorlevel 1 (
    echo Package creation failed.
    pause
    exit /b 1
)

copy /Y "IS-MalwareLab-Loader.bat" "release\IS-MalwareLab-Loader.bat" >nul

echo.
echo Done.
echo Package: release\IS-MalwareLab.zip
echo Loader template: release\IS-MalwareLab-Loader.bat
echo.
echo Upload IS-MalwareLab.zip, then paste its direct HTTPS link into PACKAGE_URL in the loader.
pause
endlocal
