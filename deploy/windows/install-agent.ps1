# Installs or upgrades vigil-agent as the Windows service "VigilAgent" on
# this machine. Run in an elevated (Administrator) PowerShell.
#
#   .\deploy\windows\install-agent.ps1 [-Server http://<server-ip>:7514] [-Build]
#
# Without -Server the address comes from VIGIL_AGENT_SERVER in the repo's .env.
#
# - Binary:  C:\Program Files\Vigil\vigil-agent.exe (replaced on upgrade)
# - Config:  C:\ProgramData\Vigil\agent.toml (created from the example once,
#            never overwritten; -Server only applies when it is created)
# - State:   C:\ProgramData\Vigil\state, log: C:\ProgramData\Vigil\agent.log
# - Service: LocalSystem, automatic start, restarts itself after a crash.
# ProgramData\Vigil is limited to SYSTEM and Administrators because the
# config will hold the mTLS client key.
param(
    [string]$Server,
    [switch]$Build
)
$ErrorActionPreference = "Stop"
if (-not $Server) {
    . (Join-Path (Split-Path -Parent $PSScriptRoot) "load-env.ps1")
    Import-VigilEnv
    $Server = $env:VIGIL_AGENT_SERVER
}
if (-not $Server) { throw "give -Server http://<server-ip>:7514 or set VIGIL_AGENT_SERVER in .env" }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this in an elevated (Administrator) PowerShell."
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$binSrc = Join-Path $root "target\release\vigil-agent.exe"
if ($Build -or -not (Test-Path $binSrc)) {
    Push-Location $root
    # cargo reports progress on stderr; with "Stop" Windows PowerShell 5.1
    # would treat that as an error when output is redirected.
    $ErrorActionPreference = "Continue"
    try { cargo build --release -p vigil-agent; if ($LASTEXITCODE) { throw "cargo build failed" } }
    finally { Pop-Location; $ErrorActionPreference = "Stop" }
}

$name = "VigilAgent"
$binDir = Join-Path $env:ProgramFiles "Vigil"
$dataDir = Join-Path $env:ProgramData "Vigil"
$bin = Join-Path $binDir "vigil-agent.exe"
$config = Join-Path $dataDir "agent.toml"

$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne "Stopped") {
    Write-Host "stopping $name"
    Stop-Service -Name $name
    (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
}

New-Item -ItemType Directory -Force -Path $binDir, $dataDir | Out-Null
Copy-Item -Force $binSrc $bin
icacls $dataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

if (-not (Test-Path $config)) {
    $example = Get-Content (Join-Path $PSScriptRoot "agent.toml.example") -Raw
    $example = $example -replace 'url = "http://[^"]*"', "url = `"$Server`""
    Set-Content -Path $config -Value $example -Encoding utf8
    Write-Host "created $config (server $Server)"
} else {
    Write-Host "kept existing $config"
}

if (-not $svc) {
    $cmd = "`"$bin`" --service --config `"$config`""
    New-Service -Name $name -BinaryPathName $cmd -DisplayName "Algieba Vigil Agent" `
        -Description "Collects Windows event logs and ships them to vigil-server." `
        -StartupType Automatic | Out-Null
    sc.exe failure $name reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
    Write-Host "registered service $name"
}

Start-Service -Name $name
Start-Sleep -Seconds 3
Get-Service -Name $name | Format-Table -AutoSize Name, Status, StartType
$log = Join-Path $dataDir "agent.log"
if (Test-Path $log) { Get-Content $log -Tail 5 }
