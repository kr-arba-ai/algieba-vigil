# Loads KEY=VALUE lines from the repo's .env (gitignored) into the process
# environment. Dot-source it: . (Join-Path $PSScriptRoot 'load-env.ps1')
# Lab-specific values (server address, SSH targets, passwords) live only in
# .env; see .env.example for the keys.
function Import-VigilEnv {
    param([switch]$Required)
    $envFile = Join-Path (Split-Path -Parent $PSScriptRoot) '.env'
    if (-not (Test-Path $envFile)) {
        if ($Required) { throw "$envFile not found (copy .env.example)" }
        return
    }
    foreach ($line in Get-Content $envFile) {
        if ($line -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$') {
            Set-Item -Path "env:$($Matches[1])" -Value $Matches[2]
        }
    }
}
