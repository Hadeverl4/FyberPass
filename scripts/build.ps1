# Biên dịch bản release vào thư mục dist.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
if (-not (Test-Path $cargo)) { $cargo = 'cargo' }

Push-Location $root
try {
    & $cargo build --release --locked --workspace
    if ($LASTEXITCODE -ne 0) { throw 'Biên dịch thất bại.' }
    $dist = Join-Path $root 'dist'
    New-Item -ItemType Directory -Force $dist | Out-Null
    foreach ($f in 'FyberPass.exe', 'fyberpass-ui.exe', 'fyberpass-service.exe', 'fyberpass-bridge.exe', 'fyberpass-probe.exe') {
        Copy-Item (Join-Path $root "target\release\$f") $dist -Force
    }
    Copy-Item (Join-Path $root 'assets\icon.ico') $dist -Force
    $ext = Join-Path $dist 'extension'
    if (Test-Path $ext) { Remove-Item $ext -Recurse -Force }
    Copy-Item (Join-Path $root 'extension') $ext -Recurse
    Move-Item (Join-Path $ext 'native-host.json') $dist -Force
    Get-ChildItem $dist | Select-Object Name, Length
} finally {
    Pop-Location
}
