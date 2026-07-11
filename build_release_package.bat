@echo off
setlocal EnableExtensions
chcp 65001 >nul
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
    "$zip=Join-Path $root ('release\IS-MalwareLab_0.5.4.1_' + (Get-Date -Format yyyyMMdd) + '.zip');" ^
    "$exe=Join-Path $root 'dist\IS-MalwareLab.exe';" ^
    "$setupVersioned=Join-Path $root 'release\IS-MalwareLab_Setup_0.5.4.1.exe';" ^
    "$setupGeneric=Join-Path $root 'release\IS-MalwareLab_Setup.exe';" ^
    "$dbExample=Join-Path $root 'database_url.example.txt';" ^
    "$envExample=Join-Path $root '.env.example';" ^
    "$readme=Join-Path $root 'README.md';" ^
    "$techDoc=Join-Path $root 'TECH_BUILD_DOCUMENT.md';" ^
    "$changelog=Join-Path $root 'CHANGELOG.md';" ^
    "$security=Join-Path $root 'SECURITY.md';" ^
    "if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force; }" ^
    "New-Item -ItemType Directory -Force -Path $stage | Out-Null;" ^
    "Copy-Item -LiteralPath $exe -Destination (Join-Path $stage 'IS-MalwareLab.exe') -Force;" ^
    "if (Test-Path $setupVersioned) { Copy-Item -LiteralPath $setupVersioned -Destination (Join-Path $stage 'IS-MalwareLab_Setup_0.5.4.1.exe') -Force; } elseif (Test-Path $setupGeneric) { Copy-Item -LiteralPath $setupGeneric -Destination (Join-Path $stage 'IS-MalwareLab_Setup.exe') -Force; }" ^
    "if (Test-Path $dbExample) { Copy-Item -LiteralPath $dbExample -Destination (Join-Path $stage 'database_url.example.txt') -Force; }" ^
    "if (Test-Path $envExample) { Copy-Item -LiteralPath $envExample -Destination (Join-Path $stage '.env.example') -Force; }" ^
    "if (Test-Path $readme) { Copy-Item -LiteralPath $readme -Destination (Join-Path $stage 'README.md') -Force; }" ^
    "if (Test-Path $techDoc) { Copy-Item -LiteralPath $techDoc -Destination (Join-Path $stage 'TECH_BUILD_DOCUMENT.md') -Force; }" ^
    "if (Test-Path $changelog) { Copy-Item -LiteralPath $changelog -Destination (Join-Path $stage 'CHANGELOG.md') -Force; }" ^
    "if (Test-Path $security) { Copy-Item -LiteralPath $security -Destination (Join-Path $stage 'SECURITY.md') -Force; }" ^
    "if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force; }" ^
    "Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force;"
if errorlevel 1 (
    echo Package creation failed.
    pause
    exit /b 1
)

echo.
echo Done.
echo Package created in release\ with the name IS-MalwareLab_0.5.4.1_YYYYMMDD.zip
echo.
pause
endlocal
