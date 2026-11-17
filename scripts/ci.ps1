# BootSeal local CI - the same steps as .github/workflows/ci.yml, no GitHub runner needed.
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\ci.ps1
# Run from an elevated shell to also exercise the hardware paths (TPM, ESP, Secure Boot);
# non-elevated runs verify the build and the offline test suite, which is the gate.

$ErrorActionPreference = "Stop"

# --- locate dotnet (user-local installs may be missing from PATH in non-login shells)
$dotnetExe = $null
if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    $dotnetExe = "dotnet"
} elseif (Test-Path "$env:USERPROFILE\.dotnet\dotnet.exe") {
    $dotnetExe = "$env:USERPROFILE\.dotnet\dotnet.exe"
    $env:DOTNET_ROOT = "$env:USERPROFILE\.dotnet"
} else {
    Write-Host "error: dotnet SDK not found (PATH or %USERPROFILE%\.dotnet)." -ForegroundColor Red
    exit 3
}

$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    # --- build
    Write-Host "== build (Release) ==" -ForegroundColor Cyan
    & $dotnetExe build -c Release
    if ($LASTEXITCODE -ne 0) { Write-Host "BUILD FAILED" -ForegroundColor Red; exit 1 }

    # --- test (xunit.v3 / MTP: invoke the test executable directly - same as CI;
    #     `dotnet test` in MTP mode needs a named-pipe handshake that some shells block)
    Write-Host "== test ==" -ForegroundColor Cyan
    & "$root\tests\BootSeal.Tests\bin\Release\net10.0\BootSeal.Tests.exe"
    if ($LASTEXITCODE -ne 0) { Write-Host "TESTS FAILED" -ForegroundColor Red; exit 1 }

    # --- CLI smoke (hardware probes fail cleanly when absent; exit code is informational)
    Write-Host "== cli smoke ==" -ForegroundColor Cyan
    & "$root\src\BootSeal.Cli\bin\Release\net10.0-windows\BootSeal.Cli.exe" status
    Write-Host "(smoke exit $LASTEXITCODE - non-zero is fine without elevation/TPM)"
}
finally {
    Pop-Location
}

Write-Host "CI OK" -ForegroundColor Green
exit 0
