@echo off
setlocal EnableDelayedExpansion

title Rob Run Probe -- Local EXE Builder

echo =============================================
echo  Rob Run Probe EXE Builder
echo =============================================
echo.

:: Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not found on PATH.
    echo         Install Python 3.10+ from https://python.org
    pause
    exit /b 1
)
for /f "tokens=*" %%v in ('python --version 2^>^&1') do echo Python: %%v

:: Check admin rights
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [WARN] Not running as Administrator.
    echo        The EXE will build but MUST RUN as Administrator (WinDivert requirement).
    echo.
)

:: Verify WinDivert files
if not exist "driver\WinDivert.dll" (
    echo [ERROR] driver\WinDivert.dll missing - re-extract the zip
    pause
    exit /b 1
)
if not exist "driver\WinDivert64.sys" (
    echo [ERROR] driver\WinDivert64.sys missing - re-extract the zip
    pause
    exit /b 1
)
echo WinDivert files: OK

:: Create default config.json if missing
if not exist "config.json" (
    echo Creating default config.json...
    powershell -NoProfile -Command ^
        "$p = 'C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe'.Replace('\','\\'); [IO.File]::WriteAllText('config.json',\"{`\`\"game_exe`\`\": `\`\"$p`\`\"}`n\",'utf-8')"
    echo config.json created
)

:: Install dependencies
echo.
echo Installing Python dependencies...
python -m pip install --quiet --upgrade pip
python -m pip install --quiet psutil pyinstaller
if %errorlevel% neq 0 (
    echo [ERROR] Failed to install dependencies
    pause
    exit /b 1
)
echo Dependencies installed

:: Build main EXE
echo.
echo Building rob-run-probe.exe...
pyinstaller build_exe.spec --clean --noconfirm
if %errorlevel% neq 0 (
    echo [ERROR] Main EXE build failed
    pause
    exit /b 1
)
if not exist "dist\rob-run-probe.exe" (
    echo [ERROR] Main EXE not found after build
    pause
    exit /b 1
)
for %%f in (dist\rob-run-probe.exe) do echo Main EXE built: dist\rob-run-probe.exe (%%f bytes)

:: Build keeper EXE
echo.
echo Building rob-run-probe-keeper.exe...
pyinstaller build_keeper.spec --clean --noconfirm
if %errorlevel% neq 0 (
    echo [ERROR] Keeper EXE build failed
    pause
    exit /b 1
)
if not exist "dist\rob-run-probe-keeper.exe" (
    echo [ERROR] Keeper EXE not found after build
    pause
    exit /b 1
)
for %%f in (dist\rob-run-probe-keeper.exe) do echo Keeper EXE built: dist\rob-run-probe-keeper.exe (%%f bytes)

echo.
echo =============================================
echo  Build Complete!
echo =============================================
echo.
echo Run as Administrator:
echo   dist\rob-run-probe.exe           ^<-- Main broker
echo   dist\rob-run-probe-keeper.exe    ^<-- Auto-restarting keeper
echo.
echo Config: Edit config.json to set your ROB RUN.exe path
echo.
pause
exit /b 0