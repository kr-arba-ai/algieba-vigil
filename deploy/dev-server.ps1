# Builds and runs vigil-server with settings from the repo's .env file
# (KEY=VALUE lines: VIGIL_LISTEN, VIGIL_PG_URL, VIGIL_CH_URL, ...).
# Optional in .env: ANTHROPIC_API_KEY=... turns on the "AI로 분석하기" button,
# VIGIL_AI_MODEL=... picks the model (default claude-opus-5-5).
# Start deploy/storage-tunnel.ps1 first when storage is reached by tunnel.
#
# Usage: .\deploy\dev-server.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "load-env.ps1")
Import-VigilEnv -Required

Push-Location $root
try {
    cargo run -p vigil-server
} finally {
    Pop-Location
}
