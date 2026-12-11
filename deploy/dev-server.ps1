# Builds and runs vigil-server with settings from the repo's .env file
# (KEY=VALUE lines: VIGIL_LISTEN, VIGIL_PG_URL, VIGIL_CH_URL, ...).
# Start deploy/storage-tunnel.ps1 first when storage is reached by tunnel.
#
# Usage: .\deploy\dev-server.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root ".env"
if (-not (Test-Path $envFile)) { throw "$envFile not found" }

foreach ($line in Get-Content $envFile) {
    if ($line -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$') {
        Set-Item -Path "env:$($Matches[1])" -Value $Matches[2]
    }
}

Push-Location $root
try {
    cargo run -p vigil-server
} finally {
    Pop-Location
}
