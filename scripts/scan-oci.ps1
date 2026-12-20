#requires -Version 5.1
<#
.SYNOPSIS
Scans a local nginr OCI image with the pinned Trivy image.

.DESCRIPTION
Does not push, sign, or print registry credentials. The image must already
exist in the local Docker daemon.

.EXAMPLE
./scripts/scan-oci.ps1 -Image nginr:release-scan
#>
[CmdletBinding()]
param(
    [string]$Image = "nginr:release-scan",
    [string]$TrivyImage = "aquasec/trivy@sha256:ab70a02200597efa04748f210f793936eb647cbcdb0ea69cc30b226d6f5a22c7",
    [string]$Severity = "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($Image)) {
    throw "-Image must not be empty"
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "docker CLI was not found in PATH"
}

$oldEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& docker image inspect $Image 2>$null | Out-Null
$inspectExit = $LASTEXITCODE
$ErrorActionPreference = $oldEap
if ($inspectExit -ne 0) {
    throw "image $Image is not present locally"
}

& docker run --rm `
    -v /var/run/docker.sock:/var/run/docker.sock `
    $TrivyImage `
    image --scanners vuln --severity $Severity --format table `
    $Image
exit $LASTEXITCODE
