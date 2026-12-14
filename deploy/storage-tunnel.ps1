# Fallback: opens an SSH tunnel to the storage host so vigil-server on this PC can
# reach PostgreSQL and ClickHouse if their ports are closed to the LAN. Normally
# not needed: the storage host's firewall opens 5432/8123 to the server PC
# only, and .env points at the storage host directly.
#   local 127.0.0.1:15432 -> host 5432 (PostgreSQL)
#   local 127.0.0.1:18123 -> host 8123 (ClickHouse HTTP)
# Runs in the foreground; stop with Ctrl+C.
#
# Usage: .\deploy\storage-tunnel.ps1 [user@storage-host]
# Without an argument the target comes from VIGIL_STORAGE_SSH in .env.
param([string]$Target)
if (-not $Target) {
    . (Join-Path $PSScriptRoot "load-env.ps1")
    Import-VigilEnv
    $Target = $env:VIGIL_STORAGE_SSH
}
if (-not $Target) { throw "give user@storage-host or set VIGIL_STORAGE_SSH in .env" }

ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 `
    -L 127.0.0.1:15432:127.0.0.1:5432 `
    -L 127.0.0.1:18123:127.0.0.1:8123 `
    $Target
