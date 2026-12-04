<#
.SYNOPSIS
    Build rob-run-probe EXE locally using PyInstaller

.DESCRIPTION
    This script builds the rob-run-probe.exe and rob-run-probe-keeper.exe
    from the Python source code. Run from an elevated PowerShell prompt.

.REQUIREMENTS
    - Python 3.10+ on PATH
    - pip packages: psutil, pyinstaller
    - WinDivert.dll and WinDivert64.sys in driver\ folder (bundled in zip)
#>

param(
    [switch]$Clean,
    [switch]$NoUpX
)

Write-Host "=== Rob Run Probe EXE Builder ===" -ForegroundColor Cyan
Write-Host ""

# Check Python
try {
    $pyVersion = python --version 2>&1
    Write-Host "Python: $pyVersion" -ForegroundColor Green
} catch {
    Write-Error "Python not found on PATH. Install Python 3.10+ from https://python.org"
    exit 1
}

# Check admin rights (required for WinDivert)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "Not running as Administrator. WinDivert requires elevation at runtime."
    Write-Warning "The EXE will still build, but must be RUN as Administrator."
}

# Verify WinDivert files
$driverDll = "driver\WinDivert.dll"
$driverSys = "driver\WinDivert64.sys"
if (-not (Test-Path $driverDll)) {
    Write-Error "Missing $driverDll - re-extract the zip"
    exit 1
}
if (-not (Test-Path $driverSys)) {
    Write-Error "Missing $driverSys - re-extract the zip"
    exit 1
}
Write-Host "WinDivert files verified" -ForegroundColor Green

# Create default config.json if missing
if (-not (Test-Path "config.json")) {
    $defaultPath = "C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe"
    $json = @{ game_exe = $defaultPath } | ConvertTo-Json
    Set-Content -Path "config.json" -Value $json -Encoding utf8
    Write-Host "Created default config.json" -ForegroundColor Green
}

# Install dependencies
Write-Host "Installing Python dependencies..." -ForegroundColor Cyan
python -m pip install --quiet --upgrade pip
python -m pip install --quiet psutil pyinstaller
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to install dependencies"
    exit 1
}
Write-Host "Dependencies installed" -ForegroundColor Green

# Build arguments
$upxArg = if ($NoUpX) { "--noupx" } else { "" }
$cleanArg = if ($Clean) { "--clean" } else { "" }

# Build main EXE
Write-Host "Building rob-run-probe.exe..." -ForegroundColor Cyan
$mainArgs = "build_exe.spec $cleanArg --noconfirm $upxArg"
pyinstaller $mainArgs
if ($LASTEXITCODE -ne 0 -or -not (Test-Path "dist\rob-run-probe.exe")) {
    Write-Error "Main EXE build failed"
    exit 1
}
$mainSize = (Get-Item "dist\rob-run-probe.exe").Length
Write-Host "Main EXE built: dist\rob-run-probe.exe ($mainSize bytes)" -ForegroundColor Green

# Build keeper EXE
Write-Host "Building rob-run-probe-keeper.exe..." -ForegroundColor Cyan
$keeperArgs = "build_keeper.spec $cleanArg --noconfirm $upxArg"
pyinstaller $keeperArgs
if ($LASTEXITCODE -ne 0 -or -not (Test-Path "dist\rob-run-probe-keeper.exe")) {
    Write-Error "Keeper EXE build failed"
    exit 1
}
$keeperSize = (Get-Item "dist\rob-run-probe-keeper.exe").Length
Write-Host "Keeper EXE built: dist\rob-run-probe-keeper.exe ($keeperSize bytes)" -ForegroundColor Green

Write-Host ""
Write-Host "=== Build Complete ===" -ForegroundColor Cyan
Write-Host "Run as Administrator:" -ForegroundColor Yellow
Write-Host "  .\dist\rob-run-probe.exe           # Main broker"
Write-Host "  .\dist\rob-run-probe-keeper.exe    # Auto-restarting keeper"
Write-Host ""
Write-Host "Config: Edit config.json to set your ROB RUN.exe path" -ForegroundColor Yellow