# Step gate. Run this before and after every change; nothing advances on red.
#   .\check.ps1
#
# pyproject sets --timeout=120 for every pytest run, so a hung test fails the
# gate and names itself instead of blocking it.
$ErrorActionPreference = "Stop"
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$failed = @()

Write-Host "`n=== ruff format check ===" -ForegroundColor Cyan
& $py -m ruff format --check .
if ($LASTEXITCODE -ne 0) { $failed += "format" }

Write-Host "`n=== ruff lint ===" -ForegroundColor Cyan
& $py -m ruff check .
if ($LASTEXITCODE -ne 0) { $failed += "lint" }

Write-Host "`n=== unit tests ===" -ForegroundColor Cyan
& $py -m pytest tests/unit -q
if ($LASTEXITCODE -ne 0) { $failed += "unit" }

Write-Host "`n=== negative tests (must reject) ===" -ForegroundColor Cyan
& $py -m pytest tests/negative -q
if ($LASTEXITCODE -ne 0) { $failed += "negative" }

Write-Host "`n=== interop + differential (differential needs a Keycloak; skipped without) ===" -ForegroundColor Cyan
& $py -m pytest tests/interop tests/differential -q
if ($LASTEXITCODE -ne 0) { $failed += "interop" }

Write-Host "`n=== full suite with coverage of intent ===" -ForegroundColor Cyan
& $py -m pytest -q
if ($LASTEXITCODE -ne 0) { $failed += "full" }

if ($failed.Count -gt 0) {
    Write-Host "`nFAILED: $($failed -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host "`nALL GREEN" -ForegroundColor Green
