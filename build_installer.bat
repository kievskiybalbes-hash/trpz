@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

if not exist "dist\IS-MalwareLab.exe" (
    echo dist\IS-MalwareLab.exe not found. Building EXE first...
    call build_exe.bat
    if errorlevel 1 (
        echo EXE build failed.
        pause
        exit /b 1
    )
)

set "ISCC_EXE="
for %%P in (
    "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
    "%ProgramFiles%\Inno Setup 6\ISCC.exe"
    "%ProgramFiles(x86)%\Inno Setup 5\ISCC.exe"
    "%ProgramFiles%\Inno Setup 5\ISCC.exe"
) do (
    if not defined ISCC_EXE if exist %%~P set "ISCC_EXE=%%~P"
)

if not defined ISCC_EXE (
    for /f "delims=" %%I in ('where ISCC.exe 2^>nul') do (
        if not defined ISCC_EXE set "ISCC_EXE=%%I"
    )
)

if not defined ISCC_EXE (
    echo Inno Setup is not installed or ISCC.exe was not found.
    echo Use installer.iss with Inno Setup to build the installer manually.
    pause
    exit /b 1
)

if not exist "release" mkdir "release"

echo Building installer with Inno Setup...
"%ISCC_EXE%" /O"%CD%\release" "installer.iss"
if errorlevel 1 (
    echo Installer build failed.
    pause
    exit /b 1
)

if exist "release\IS-MalwareLab_Setup_0.5.4.1.exe" (
    copy /Y "release\IS-MalwareLab_Setup_0.5.4.1.exe" "release\IS-MalwareLab_Setup.exe" >nul
) else if exist "release\IS-MalwareLab_Setup.exe" (
    copy /Y "release\IS-MalwareLab_Setup.exe" "release\IS-MalwareLab_Setup_0.5.4.1.exe" >nul
)

if exist "release\IS-MalwareLab_Setup_0.5.4.1.exe" (
    echo Installer location: %CD%\release\IS-MalwareLab_Setup_0.5.4.1.exe
) else if exist "release\IS-MalwareLab_Setup.exe" (
    echo Installer location: %CD%\release\IS-MalwareLab_Setup.exe
) else (
    echo Installer file was not created.
    pause
    exit /b 1
)

pause
endlocal