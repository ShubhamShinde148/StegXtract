# ============================================================
# StegXtract v2.2 — Windows Auto-Setup (PowerShell)
# ============================================================
# Usage: Run as Administrator
#   Set-ExecutionPolicy Bypass -Scope Process
#   .\setup_windows.ps1

$ErrorActionPreference = "Continue"

Write-Host ""
Write-Host "  ╔══════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "  ║  StegXtract v2.2 — Auto Setup (Windows)          ║" -ForegroundColor Cyan
Write-Host "  ╚══════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

function Info($msg) { Write-Host "  [+] $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "  [!] $msg" -ForegroundColor Yellow }

# Check Python
Info "Checking Python..."
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    $python = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $python) {
    Warn "Python not found! Install from https://python.org"
    Write-Host "  Or run: winget install Python.Python.3.12" -ForegroundColor Yellow
    exit 1
}
$pyVersion = & python --version 2>&1
Info "Found: $pyVersion"

# Install Python packages
Info "Installing Python packages..."
& python -m pip install --quiet --upgrade pip 2>$null
& python -m pip install --quiet `
    Pillow numpy scipy fpdf2 colorama matplotlib flask pyyaml `
    2>$null

if ($LASTEXITCODE -ne 0) {
    Warn "Some pip installs may have failed, trying individually..."
    foreach ($pkg in @("Pillow", "numpy", "scipy", "fpdf2", "colorama", "matplotlib", "flask", "pyyaml")) {
        & python -m pip install --quiet $pkg 2>$null
    }
}

# Check for optional tools
Info "Checking optional external tools..."
$tools = @("exiftool", "strings", "binwalk", "ffmpeg")
foreach ($tool in $tools) {
    $found = Get-Command $tool -ErrorAction SilentlyContinue
    if ($found) {
        Write-Host "  ✓ $tool" -ForegroundColor Green
    } else {
        Write-Host "  ✗ $tool (not found - optional)" -ForegroundColor DarkGray
    }
}

# Verify Python packages
Info "Verifying Python packages..."
& python -c @"
import importlib
for pkg in ['PIL', 'numpy', 'scipy', 'fpdf', 'colorama', 'matplotlib', 'flask']:
    try:
        importlib.import_module(pkg)
        print(f'  OK  {pkg}')
    except ImportError:
        print(f'  FAIL {pkg}')
"@

Write-Host ""
Write-Host "  ╔══════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "  ║  ✓ StegXtract setup complete!                    ║" -ForegroundColor Green
Write-Host "  ║                                                  ║" -ForegroundColor Green
Write-Host "  ║  Run: python stegxtract.py image.png             ║" -ForegroundColor Green
Write-Host "  ║  Web: python web_ui.py                           ║" -ForegroundColor Green
Write-Host "  ╚══════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""
