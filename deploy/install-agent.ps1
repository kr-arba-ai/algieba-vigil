# Copies the packaged agent to a Linux host and installs it there.
# Usage: .\deploy\install-agent.ps1 [user@linux-host]
# Without an argument the target comes from VIGIL_AGENT_SSH in .env.
# Run build-agent.ps1 first. The user needs passwordless sudo on the host.
# An existing /etc/vigil/agent.toml on the host is kept.
param([string]$Target)
if (-not $Target) {
    . (Join-Path $PSScriptRoot 'load-env.ps1')
    Import-VigilEnv
    $Target = $env:VIGIL_AGENT_SSH
}
if (-not $Target) { throw 'give user@linux-host or set VIGIL_AGENT_SSH in .env' }
# Native tools write progress to stderr; failures are caught via $LASTEXITCODE.
$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'
$pkg = Join-Path (Split-Path $PSScriptRoot -Parent) 'dist\vigil-agent-linux-x86_64.tar.gz'
if (-not (Test-Path $pkg)) { throw "missing $pkg - run deploy\build-agent.ps1 first" }

scp $pkg "${Target}:/tmp/vigil-agent.tar.gz"
if ($LASTEXITCODE -ne 0) { throw "scp failed" }
ssh $Target 'set -e; cd /tmp && rm -rf vigil-agent && tar xzf vigil-agent.tar.gz && sudo sh vigil-agent/install.sh && sudo systemctl restart vigil-agent && rm -rf /tmp/vigil-agent /tmp/vigil-agent.tar.gz'
if ($LASTEXITCODE -ne 0) { throw "install failed" }
