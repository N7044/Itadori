# scripts/clean_install_check.ps1
# Automates a clean-environment installation check using uv.

$ErrorActionPreference = "Continue"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$TempDir = [System.IO.Path]::GetTempPath()
$Guid = [System.Guid]::NewGuid().ToString("N")
$VenvDir = Join-Path $TempDir ("challenger_clean_" + $Guid)

Write-Host "================================================================="
Write-Host " SECURITY ASSESSMENT CHALLENGER - CLEAN INSTALL CHECK"
Write-Host "================================================================="
Write-Host "Repo Root: $RepoRoot"
Write-Host "Temp Venv: $VenvDir"
Write-Host ""

$StepResults = [System.Collections.Generic.List[PSCustomObject]]::new()

function Record-Step {
    param(
        [string]$StepName,
        [bool]$Success,
        [string]$Message
    )
    $status = if ($Success) { "PASS" } else { "FAIL" }
    $color = if ($Success) { "Green" } else { "Red" }
    Write-Host "[$status] $StepName - $Message" -ForegroundColor $color
    $StepResults.Add([PSCustomObject]@{
        Step = $StepName
        Success = $Success
        Status = $status
        Message = $Message
    })
}

try {
    # Step 1: Create fresh temp virtual environment with uv
    Write-Host "`n--> Creating fresh virtual environment with uv..."
    uv venv $VenvDir --quiet
    $VenvPython = Join-Path $VenvDir "Scripts\python.exe"
    $VenvChallenger = Join-Path $VenvDir "Scripts\challenger.exe"

    if (Test-Path $VenvPython) {
        Record-Step "Create Virtualenv" $true "Clean venv created at $VenvDir"
    } else {
        Record-Step "Create Virtualenv" $false "Failed to find python.exe at $VenvPython"
        exit 1
    }

    # Step 2: Install project from pyproject.toml with dev dependencies
    Write-Host "`n--> Installing project from pyproject.toml into fresh venv..."
    $installOutput = uv pip install --python $VenvPython "${RepoRoot}[dev]" 2>&1
    if ($LASTEXITCODE -eq 0 -and (Test-Path $VenvChallenger)) {
        Record-Step "Install Package" $true "Package and dependencies installed successfully"
    } else {
        Record-Step "Install Package" $false "uv pip install failed with exit code $LASTEXITCODE"
        exit 1
    }

    # Step 3: Run challenger --help
    Write-Host "`n--> Testing 'challenger --help' entry point..."
    $helpOutput = & $VenvChallenger --help 2>&1
    if ($LASTEXITCODE -eq 0 -and ($helpOutput -match "Security Assessment Challenger")) {
        Record-Step "CLI Entry Point (--help)" $true "'challenger --help' executed with exit code 0"
    } else {
        Record-Step "CLI Entry Point (--help)" $false "'challenger --help' failed (exit code $LASTEXITCODE)"
    }

    # Step 4: Run python -m challenger --help
    Write-Host "`n--> Testing 'python -m challenger --help'..."
    $moduleHelpOutput = & $VenvPython -m challenger --help 2>&1
    if ($LASTEXITCODE -eq 0 -and ($moduleHelpOutput -match "Security Assessment Challenger")) {
        Record-Step "Module Execution (python -m challenger)" $true "'python -m challenger --help' executed with exit code 0"
    } else {
        Record-Step "Module Execution (python -m challenger)" $false "'python -m challenger' failed (exit code $LASTEXITCODE)"
    }

    # Step 5: Run challenger scan with missing config (expect exit code 2)
    Write-Host "`n--> Testing missing config error handling (expect exit code 2)..."
    $nonExistentConfig = Join-Path $TempDir "non_existent_config_$Guid.yaml"
    & $VenvChallenger scan $nonExistentConfig 2>&1 | Out-Null
    $scanExitCode = $LASTEXITCODE
    if ($scanExitCode -eq 2) {
        Record-Step "Missing Config Exit Code" $true "Exited with code 2 as expected"
    } else {
        Record-Step "Missing Config Exit Code" $false "Expected exit code 2, got $scanExitCode"
    }

    # Step 6: Run full pytest suite in clean environment
    Write-Host "`n--> Running full pytest suite in clean environment..."
    $pytestOutput = & $VenvPython -m pytest -q $RepoRoot 2>&1
    $pytestExitCode = $LASTEXITCODE
    Write-Host $pytestOutput
    if ($pytestExitCode -eq 0) {
        Record-Step "Pytest Suite" $true "All tests passed in clean environment"
    } else {
        Record-Step "Pytest Suite" $false "Pytest failed with exit code $pytestExitCode"
    }

} finally {
    # Step 7: Clean up temporary venv
    Write-Host "`n--> Cleaning up temporary virtual environment..."
    if (Test-Path $VenvDir) {
        Remove-Item -Recurse -Force $VenvDir -ErrorAction SilentlyContinue
        if (-not (Test-Path $VenvDir)) {
            Record-Step "Cleanup" $true "Removed $VenvDir"
        } else {
            Record-Step "Cleanup" $false "Failed to completely remove $VenvDir"
        }
    }
}

Write-Host "`n================================================================="
Write-Host " CLEAN INSTALL CHECK SUMMARY"
Write-Host "================================================================="
$allPassed = $true
foreach ($res in $StepResults) {
    $c = if ($res.Success) { "Green" } else { "Red" }
    Write-Host ("  {0,-35} : [{1}]" -f $res.Step, $res.Status) -ForegroundColor $c
    if (-not $res.Success) { $allPassed = $false }
}
Write-Host "================================================================="

if ($allPassed) {
    Write-Host "ALL CHECKS PASSED: Clean install verified successfully." -ForegroundColor Green
    exit 0
} else {
    Write-Host "ONE OR MORE CHECKS FAILED." -ForegroundColor Red
    exit 1
}
