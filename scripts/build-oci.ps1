#requires -Version 5.1
<#
.SYNOPSIS
Builds the nginr release OCI image from Dockerfile.release.

.DESCRIPTION
By default builds linux/amd64 and loads the image into the local Docker
daemon for smoke tests. Use -Push to publish a single-architecture image,
-MultiArch to publish linux/amd64 + linux/arm64, and -Attest to attach
BuildKit SBOM and provenance attestations to a pushed image.

No registry credentials or signing keys are read or stored by this script.
Run `docker login` yourself before using -Push.

.EXAMPLE
./scripts/build-oci.ps1 -ImageTag nginr:dev -Arch amd64

.EXAMPLE
./scripts/build-oci.ps1 -ImageTag registry.example/nginr:0.1.0 `
    -Version 0.1.0 -Commit (git rev-parse HEAD) -MultiArch -Push -Attest
#>
[CmdletBinding()]
param(
    [string]$ImageTag = "nginr:dev",
    [string]$Version = "",
    [string]$Commit = "",
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [switch]$MultiArch,
    [switch]$Push,
    [switch]$Attest,
    [string]$Builder = ""
)

$ErrorActionPreference = "Stop"

function Invoke-Docker {
    param([string[]]$DockerArgs)

    Write-Host ("+ docker " + ($DockerArgs -join " "))
    & docker @DockerArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "docker CLI was not found in PATH"
}

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$cargoToml = Join-Path $root "Cargo.toml"
$dockerfile = Join-Path $root "Dockerfile.release"
if (-not (Test-Path -LiteralPath $dockerfile -PathType Leaf)) {
    throw "Dockerfile.release was not found at $dockerfile"
}

if ([string]::IsNullOrWhiteSpace($ImageTag)) {
    throw "-ImageTag must not be empty"
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $versionLine = Get-Content -LiteralPath $cargoToml |
        Where-Object { $_ -match '^version\s*=\s*"([^"]+)"' } |
        Select-Object -First 1
    if (-not $versionLine -or $versionLine -notmatch '^version\s*=\s*"([^"]+)"') {
        throw "Could not read the package version from Cargo.toml; pass -Version"
    }
    $Version = $Matches[1]
}
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$') {
    throw "-Version must be a SemVer string such as 0.1.0 or 0.1.0-rc.1"
}

if ([string]::IsNullOrWhiteSpace($Commit)) {
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    # Do not pipe git through Select-Object -First: stopping the native
    # pipeline early makes $LASTEXITCODE unreliable in Windows PowerShell 5.1.
    $detectedCommit = & git -C $root rev-parse HEAD 2>$null
    $gitExit = $LASTEXITCODE
    $ErrorActionPreference = $oldEap
    if ($gitExit -ne 0 -or [string]::IsNullOrWhiteSpace([string]$detectedCommit)) {
        throw "Could not detect the git commit; pass -Commit with 7..64 hexadecimal characters"
    }
    $Commit = [string]$detectedCommit
}
$Commit = $Commit.Trim().ToLowerInvariant()
if ($Commit -notmatch '^[0-9a-f]{7,64}$') {
    throw "-Commit must contain 7..64 hexadecimal characters"
}

if ($MultiArch -and -not $Push) {
    throw "-MultiArch requires -Push: buildx cannot load a multi-platform manifest into the local Docker image store"
}
if ($Attest -and -not $Push) {
    throw "-Attest requires -Push in this script: local --load attestation support depends on the Docker/Buildx driver"
}

if ($MultiArch) {
    $platforms = "linux/amd64,linux/arm64"
} else {
    $platforms = "linux/$Arch"
}

$builderName = $Builder
$autoBuilder = $false
if ([string]::IsNullOrWhiteSpace($builderName) -and ($MultiArch -or $Attest)) {
    # The default "docker" driver cannot export multiple platforms or
    # attestations. Reuse one named docker-container builder for releases.
    $builderName = "nginr-oci-builder"
    $autoBuilder = $true
}

if (-not [string]::IsNullOrWhiteSpace($builderName)) {
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & docker buildx inspect $builderName 2>$null | Out-Null
    $inspectExit = $LASTEXITCODE
    $ErrorActionPreference = $oldEap

    if ($inspectExit -ne 0) {
        if (-not $autoBuilder) {
            throw "Buildx builder '$builderName' does not exist; create it or omit -Builder"
        }
        Invoke-Docker @("buildx", "create", "--name", $builderName, "--driver", "docker-container", "--bootstrap")
    } else {
        Invoke-Docker @("buildx", "inspect", "--bootstrap", $builderName)
    }
}

$dockerArgs = @(
    "buildx", "build",
    "--platform", $platforms,
    "--file", "Dockerfile.release",
    "--tag", $ImageTag,
    "--build-arg", "VERSION=$Version",
    "--build-arg", "NGINR_BUILD_COMMIT=$Commit"
)
if (-not [string]::IsNullOrWhiteSpace($builderName)) {
    $dockerArgs += @("--builder", $builderName)
}
if ($Push) {
    $dockerArgs += "--push"
} else {
    $dockerArgs += "--load"
}
if ($Attest) {
    $dockerArgs += @("--sbom=true", "--provenance=mode=max")
}
$dockerArgs += "."

Write-Host "version=$Version commit=$Commit platforms=$platforms tag=$ImageTag"
Push-Location -LiteralPath $root
try {
    Invoke-Docker $dockerArgs
} finally {
    Pop-Location
}

if ($Push) {
    Write-Host "Pushed $ImageTag ($platforms)."
} else {
    Write-Host "Built and loaded $ImageTag ($platforms)."
    Write-Host "Try: docker run --rm --read-only --tmpfs /tmp $ImageTag --test /etc/nginr/nginr.conf"
}
