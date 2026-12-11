# Builds the Linux agent on this PC and packages it for install.
# Output: dist\vigil-agent-linux-x86_64.tar.gz
#   (vigil-agent, install.sh, vigil-agent.service, agent.toml.example)
# Needs: rustup target x86_64-unknown-linux-gnu, zig, cargo-zigbuild.
# glibc 2.31 baseline: runs on Ubuntu 20.04+ / Debian 11+ / RHEL 9+.
# Native tools write progress to stderr; failures are caught via $LASTEXITCODE.
$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$target = 'x86_64-unknown-linux-gnu'

Push-Location $root
try {
    cargo zigbuild --release -p vigil-agent --target "$target.2.31"
    if ($LASTEXITCODE -ne 0) { throw "cargo zigbuild failed" }

    $stage = Join-Path $root 'dist\stage\vigil-agent'
    Remove-Item -Recurse -Force (Join-Path $root 'dist\stage') -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $stage | Out-Null
    Copy-Item "target\$target\release\vigil-agent" $stage
    # Text files must reach Linux with LF endings.
    foreach ($f in 'install.sh', 'vigil-agent.service', 'agent.toml.example') {
        $text = [IO.File]::ReadAllText((Join-Path $root "deploy\linux\$f")) -replace "`r`n", "`n"
        [IO.File]::WriteAllText((Join-Path $stage $f), $text, (New-Object Text.UTF8Encoding $false))
    }

    $out = Join-Path $root 'dist\vigil-agent-linux-x86_64.tar.gz'
    tar -czf $out -C (Join-Path $root 'dist\stage') vigil-agent
    if ($LASTEXITCODE -ne 0) { throw "tar failed" }
    Remove-Item -Recurse -Force (Join-Path $root 'dist\stage')
    $item = Get-Item $out
    "built $($item.FullName) ($($item.Length) bytes)"
} finally {
    Pop-Location
}
