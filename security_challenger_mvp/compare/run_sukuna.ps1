# compare/run_sukuna.ps1
# Script to clone, sandbox, and execute Sukuna against comparison targets.

$RepoUrl = "https://github.com/OpenScanAI/Sukuna"
$DestDir = Join-Path $PSScriptRoot "sukuna"
$ErrorLog = Join-Path $PSScriptRoot "results\sukuna\error.log"

New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot "results\sukuna") | Out-Null

Write-Host "Attempting to clone Sukuna from $RepoUrl..."
$cloneOutput = git clone $RepoUrl $DestDir 2>&1 | Out-String

if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Sukuna clone failed: $cloneOutput" -ForegroundColor Red
    $cloneOutput | Out-File -FilePath $ErrorLog -Encoding utf8
    Write-Host "Recorded failure to $ErrorLog. Sukuna marked as 'could not run'."
    exit 1
}

# If clone succeeds, record pinned commit
Set-Location $DestDir
$commitHash = git rev-parse HEAD
Write-Host "Sukuna pinned to commit: $commitHash"
$commitHash | Out-File -FilePath (Join-Path $PSScriptRoot "sukuna_commit.txt") -Encoding utf8

# Execution inside isolated docker container:
Write-Host "Building isolated Sukuna docker image..."
docker build -t sukuna-sandbox -f Dockerfile .
docker run --rm --network host sukuna-sandbox --target https://safe.lab.test:8443
