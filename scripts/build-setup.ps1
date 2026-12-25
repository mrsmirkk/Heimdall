<#
.SYNOPSIS
    Собирает установщик Heimdall: один файл heimdall-setup-<версия>.exe.

.DESCRIPTION
    Установщик — это release-сборка heimdall.exe, к которой дописаны zip со службой
    (heimdalld.exe) и текстами лицензий и хвост: 16 байт "HEIMDALL.PAYLOAD" и длина zip (u64 LE).
    Формат описан в crates/ui/src/setup/payload.rs.

    Сборка — в отдельной папке target\dist\build со статическим CRT: программе не нужен
    Visual C++ Redistributable, а обычные сборки для разработки не пересобираются.

.PARAMETER Debug
    Собрать из debug-сборки (быстрее; только для проверки установщика).

.EXAMPLE
    .\scripts\build-setup.ps1
#>
param([switch]$Debug)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$profileDir = if ($Debug) { 'debug' } else { 'release' }
$cargoArgs = @('build', '-p', 'heimdall-daemon', '-p', 'heimdall-ui', '--features', 'heimdall-ui/sandbox')
if (-not $Debug) { $cargoArgs += '--release' }

$buildDir = Join-Path $root 'target\dist\build'
$saved = @{ RUSTFLAGS = $env:RUSTFLAGS; CARGO_TARGET_DIR = $env:CARGO_TARGET_DIR }
$env:RUSTFLAGS = '-C target-feature=+crt-static'
$env:CARGO_TARGET_DIR = $buildDir

Push-Location $root
try {
    # cargo пишет ход сборки в stderr; при перенаправлении вывода PowerShell 5.1
    # превращает эти строки в ошибки, поэтому успех определяем только по коду возврата.
    $ErrorActionPreference = 'Continue'
    & cargo @cargoArgs 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "cargo build завершился с кодом $code" }

    $staging = Join-Path $root 'target\dist\payload'
    New-Item -ItemType Directory -Force $staging | Out-Null
    $ErrorActionPreference = 'Continue'
    & cargo run -q -p heimdall-core --example licenses -- (Join-Path $staging 'THIRD-PARTY-LICENSES.txt') 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "список лицензий не собран: код $code" }
} finally {
    Pop-Location
    $env:RUSTFLAGS = $saved.RUSTFLAGS
    $env:CARGO_TARGET_DIR = $saved.CARGO_TARGET_DIR
}

$version = (Select-String -Path "$root\Cargo.toml" -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
$bin = Join-Path $buildDir $profileDir
$dist = Join-Path $root 'target\dist'
New-Item -ItemType Directory -Force $dist | Out-Null

Copy-Item (Join-Path $bin 'heimdalld.exe') (Join-Path $staging 'heimdalld.exe') -Force
Copy-Item (Join-Path $root 'LICENSE') (Join-Path $staging 'LICENSE.txt') -Force
$zip = Join-Path $dist 'payload.zip'
if (Test-Path $zip) { Remove-Item $zip -Force }
$files = 'heimdalld.exe', 'LICENSE.txt', 'THIRD-PARTY-LICENSES.txt' | ForEach-Object { Join-Path $staging $_ }
Compress-Archive -Path $files -DestinationPath $zip -CompressionLevel Optimal

$suffix = if ($Debug) { '-debug' } else { '' }
$out = Join-Path $dist "heimdall-setup-$version$suffix.exe"
$ui = [IO.File]::ReadAllBytes((Join-Path $bin 'heimdall.exe'))
$payload = [IO.File]::ReadAllBytes($zip)
$magic = [Text.Encoding]::ASCII.GetBytes('HEIMDALL.PAYLOAD')
$length = [BitConverter]::GetBytes([uint64]$payload.Length)

$stream = [IO.File]::Create($out)
try {
    foreach ($part in @($ui, $payload, $magic, $length)) { $stream.Write($part, 0, $part.Length) }
} finally {
    $stream.Dispose()
}

$hash = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
"$hash  $(Split-Path $out -Leaf)" | Set-Content -Encoding ascii "$out.sha256"
$size = '{0:N1}' -f ((Get-Item $out).Length / 1MB)
Write-Host "Готово: $out ($size МБ)"
Write-Host "SHA-256: $hash"
