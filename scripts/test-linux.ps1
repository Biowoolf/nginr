$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "docker не найден"
    exit 1
}

Write-Host "linux: cargo test"
docker run --rm `
    -v "${root}:/work" `
    -w /work `
    -e CARGO_TARGET_DIR=/tmp/nginr-target `
    rust:1-bookworm `
    cargo test -- --test-threads=1
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
