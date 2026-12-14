$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

Write-Host "semgrep"
docker run --rm `
    -v "${root}:/src" `
    semgrep/semgrep `
    semgrep scan --config p/rust --config p/security-audit --error --metrics=off --exclude raw --exclude target /src
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not (Test-Path (Join-Path $root "Cargo.toml"))) {
    Write-Host "cargo-geiger: Cargo.toml ещё нет, прогон не засчитан"
    exit 1
}

Write-Host "cargo-geiger"
docker build -t nginr-geiger (Join-Path $root "docker\geiger")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
# stderr geiger — замечания о чужих крейтах. В PowerShell 5 это не должно рвать скрипт.
$ErrorActionPreference = "Continue"
$geigerLines = & docker run --rm `
    -v "${root}:/src" `
    -v nginr-cargo-registry:/usr/local/cargo/registry `
    -v nginr-cargo-git:/usr/local/cargo/git `
    -v nginr-cargo-target:/src/target `
    nginr-geiger 2>&1
$ErrorActionPreference = "Stop"
$geiger = ($geigerLines | ForEach-Object { "$_" }) -join "`n"
Write-Host $geiger
if ($geiger -notmatch ':\)\s+nginr ') {
    Write-Host "cargo-geiger: в своём крейте есть unsafe или нет #![forbid(unsafe_code)]"
    exit 1
}

# cargo audit: локальный cargo-audit или Docker-образ nginr-audit
# (см. scripts/check-security.ps1); порядок semgrep/geiger/sonar не меняется.
Write-Host "cargo audit"
& (Join-Path $PSScriptRoot "check-security.ps1") -AuditOnly
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $env:SONAR_HOST_URL -or -not $env:SONAR_TOKEN) {
    Write-Host "SonarQube: задайте SONAR_HOST_URL и SONAR_TOKEN"
    exit 1
}

$sonarUrl = $env:SONAR_HOST_URL -replace "://(localhost|127\.0\.0\.1)([:/])", "://host.docker.internal`$2"
Write-Host "sonar-scanner -> $sonarUrl"
docker run --rm `
    -e SONAR_HOST_URL="$sonarUrl" `
    -e SONAR_TOKEN="$env:SONAR_TOKEN" `
    -v "${root}:/usr/src" `
    sonarsource/sonar-scanner-cli
exit $LASTEXITCODE
