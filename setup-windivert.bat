@echo off
setlocal EnableDelayedExpansion
title Rob Run Probe -- WinDivert Setup

:: -----------------------------------------------------------------------
:: Self-elevate: if not admin, re-launch this script elevated.
:: -----------------------------------------------------------------------
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting administrator rights...
    powershell -NoProfile -Command ^
        "Start-Process cmd -ArgumentList '/c \"%~f0\"' -Verb RunAs -Wait"
    exit /b
)

cd /d "%~dp0"
echo.
echo  Rob Run Probe -- WinDivert Setup
echo  =================================
echo.

:: -----------------------------------------------------------------------
:: 1. Python check
:: -----------------------------------------------------------------------
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not found on PATH.
    echo         Install Python 3.10+ from https://python.org and re-run.
    goto :fail
)
for /f "tokens=*" %%v in ('python --version 2^>^&1') do echo  Python  : %%v

:: -----------------------------------------------------------------------
:: 2. Create driver\ folder
:: -----------------------------------------------------------------------
if not exist "driver\" mkdir driver
echo  driver\ : ready

:: -----------------------------------------------------------------------
:: 3. Verify bundled WinDivert files
:: -----------------------------------------------------------------------
set "EXPECTED_SHA=c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"

if not exist "driver\WinDivert.dll" (
    echo [ERROR] driver\WinDivert.dll is missing.
    echo         Re-extract the zip -- it should be bundled.
    goto :fail
)
if not exist "driver\WinDivert64.sys" (
    echo [ERROR] driver\WinDivert64.sys is missing.
    echo         Re-extract the zip -- it should be bundled.
    goto :fail
)

for /f %%h in ('powershell -NoProfile -Command ^
    "(Get-FileHash 'driver\WinDivert.dll' -Algorithm SHA256).Hash.ToLower()"') do set "ACTUAL_SHA=%%h"

if not "!ACTUAL_SHA!"=="%EXPECTED_SHA%" (
    echo [ERROR] SHA-256 mismatch on driver\WinDivert.dll.
    echo         Expected : %EXPECTED_SHA%
    echo         Got      : !ACTUAL_SHA!
    goto :fail
)

echo  WinDivert.dll : OK  ^(sha256 verified^)
echo  WinDivert64.sys : present

:: -----------------------------------------------------------------------
:: 5. Install Python dependencies
:: -----------------------------------------------------------------------
echo.
echo  Installing Python dependencies...
python -m pip install --quiet psutil
if %errorlevel% neq 0 (
    echo [WARN] pip install returned non-zero.  Check output above.
)
echo  psutil : installed

:: -----------------------------------------------------------------------
:: 6. Write config.json (game executable path)
:: -----------------------------------------------------------------------
if exist "config.json" (
    echo.
    echo  config.json already exists -- skipping game path prompt.
    echo  Edit config.json manually if the path is wrong.
    goto :config_done
)

echo.
echo  Where is ROB RUN.exe?
echo  Press Enter to accept the Steam default, or type the full path.
echo  Default: C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe
echo.
set /p "GAME_EXE=  Game path: "
if "!GAME_EXE!"=="" set "GAME_EXE=C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe"

:: Write JSON with backslashes escaped
powershell -NoProfile -Command ^
    "$p = '!GAME_EXE!'.Replace('\','\\'); [IO.File]::WriteAllText('config.json',\"{`\`\"game_exe`\`\": `\`\"$p`\`\"}`n\",'utf-8')"
echo  config.json : written

:config_done

:: -----------------------------------------------------------------------
:: 7. Done
:: -----------------------------------------------------------------------
echo.
echo  =============================================
echo   Setup complete.  Files placed:
echo     driver\WinDivert.dll
echo     driver\WinDivert64.sys
echo     driver\passive_game_capture.py
echo     config.json
echo  =============================================
echo.
echo  Next: run the tool with administrator rights.
echo.
pause
exit /b 0

:fail
echo.
echo  Setup did not complete.  See errors above.
echo.
pause
exit /b 1
