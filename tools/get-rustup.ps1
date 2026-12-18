# Downloads the official Rust installer (rustup-init.exe) and installs Rust for the current
# user. The download is checked against the SHA-256 checksum that the Rust project publishes
# next to it, and nothing is run if they differ.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$base = 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc'
$exe  = Join-Path $env:TEMP 'rustup-init.exe'

Write-Host 'Downloading rustup-init.exe ...'
Invoke-WebRequest -UseBasicParsing "$base/rustup-init.exe" -OutFile $exe

$raw = (Invoke-WebRequest -UseBasicParsing "$base/rustup-init.exe.sha256").Content
if ($raw -is [byte[]]) { $raw = [Text.Encoding]::ASCII.GetString($raw) }
$expected = ($raw.Trim() -split '\s+')[0].ToLower()
$actual   = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLower()

if ($expected -notmatch '^[0-9a-f]{64}$') {
    Remove-Item $exe -Force
    throw "Could not read the published checksum (got: $raw)"
}
if ($expected -ne $actual) {
    Remove-Item $exe -Force
    throw "CHECKSUM MISMATCH - the download was NOT run. Expected $expected but got $actual"
}
Write-Host "Checksum OK ($actual)"

& $exe -y --profile minimal
if ($LASTEXITCODE -ne 0) { throw "rustup-init failed with exit code $LASTEXITCODE" }
Remove-Item $exe -Force -ErrorAction SilentlyContinue
