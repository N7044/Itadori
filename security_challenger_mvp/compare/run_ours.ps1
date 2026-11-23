# compare/run_ours.ps1
# Runs our tool against the comparison target fixtures.

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

Write-Host "Running Security Challenger comparison scan..."
uv run python compare/run_ours.py
