# Removes the VigilAgent service and its binary. Keeps C:\ProgramData\Vigil
# (config, state, log) unless -Purge is given. Run elevated.
#
#   .\deploy\windows\uninstall-agent.ps1 [-Purge]
param([switch]$Purge)
$ErrorActionPreference = "Stop"

$name = "VigilAgent"
$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $name
        (Get-Service -Name $name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
    sc.exe delete $name | Out-Null
    Write-Host "removed service $name"
}
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $env:ProgramFiles "Vigil")
if ($Purge) {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $env:ProgramData "Vigil")
    Write-Host "removed $env:ProgramData\Vigil"
}
