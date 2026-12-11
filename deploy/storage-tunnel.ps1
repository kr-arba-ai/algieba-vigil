# Fallback: opens an SSH tunnel to the storage host so vigil-server on this PC can
# reach PostgreSQL and ClickHouse if their ports are closed to the LAN. Normally
# not needed: the OpenStack security group vigil-storage opens 5432/8123 to
# 192.168.1.50 only, and .env points at 192.168.1.229 directly.
#   local 127.0.0.1:15432 -> host 5432 (PostgreSQL)
#   local 127.0.0.1:18123 -> host 8123 (ClickHouse HTTP)
# Runs in the foreground; stop with Ctrl+C.
#
# Usage: .\deploy\storage-tunnel.ps1 [ubuntu@192.168.1.229]
param([string]$Target = "ubuntu@192.168.1.229")

ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 `
    -L 127.0.0.1:15432:127.0.0.1:5432 `
    -L 127.0.0.1:18123:127.0.0.1:8123 `
    $Target
