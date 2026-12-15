#Requires -Version 5.1
# Explicit opt-in: .\verify-failover.ps1 --run (disposable local Compose fixture).
$ErrorActionPreference = "Stop"
& python -I -B (Join-Path $PSScriptRoot "verify_failover.py") @args
exit $LASTEXITCODE
