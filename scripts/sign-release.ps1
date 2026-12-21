#requires -Version 5.1
<#
.SYNOPSIS
Signs nginr release artifacts with operator-supplied, external key material.

.DESCRIPTION
PowerShell counterpart of scripts/sign-release.sh. The signing key must live
outside this checkout. The script never generates, prints, stores or embeds
key material and never uploads or publishes artifacts.

Commands:
  deb <file>...          detached OpenPGP signature <file>.asc for each .deb
                         (gpg --detach-sign, GPG key from GNUPGHOME)
  rpm <file>...          embed an OpenPGP signature in each .rpm
                         (rpmsign --addsign, GPG key from GNUPGHOME)
  cosign-image <ref>...  cosign sign a digest-pinned OCI image reference
  cosign-blob <file>...  cosign sign-blob each file; writes <file>.sigstore.json
                         (cosign v3.1.6). cosign v2 also prints a base64
                         signature to stdout, saved as <file>.sig.
  verify-image <ref>...  cosign verify a digest-pinned OCI image reference

External key references (never defaulted, never stored in the repo):
  deb:  -KeyId / $env:NGINR_DEB_KEY_ID + -GpgHome / $env:GNUPGHOME
  rpm:  -KeyId / $env:NGINR_RPM_KEY_ID + -GpgHome / $env:GNUPGHOME
  cosign-image, cosign-blob: -KeyRef / $env:NGINR_COSIGN_KEY_REF
  verify-image:              -PubRef / $env:NGINR_COSIGN_PUB_REF

COSIGN_PASSWORD, if needed for an encrypted key, is read directly by cosign
from the environment; this script never displays or stores it.
NGINR_COSIGN_PASSWORD or NGINR_COSIGN_PASSWORD_FILE supplies that password
when COSIGN_PASSWORD is unset.
NGINR_GPG_PASSPHRASE or NGINR_GPG_PASSPHRASE_FILE unlocks a protected GPG key
and is never printed.

.EXAMPLE
./scripts/sign-release.ps1 -Command deb -DryRun -KeyId $env:NGINR_DEB_KEY_ID `
    -GpgHome D:\secure\gnupg dist\nginr_0.1.0-1_amd64.deb

.EXAMPLE
./scripts/sign-release.ps1 -Command cosign-image -DryRun `
    -KeyRef D:\secure\cosign.key registry.example/nginr@sha256:<64 hex>
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command = "",
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$Targets,
    [string]$KeyId = "",
    [string]$GpgHome = "",
    [string]$KeyRef = "",
    [string]$PubRef = "",
    [switch]$DryRun,
    [switch]$Help
)

$ErrorActionPreference = "Stop"

function Write-Usage {
    @'
Usage: scripts/sign-release.ps1 -Command <command> [options] <target>...

Commands:
  deb <file>...          Detached OpenPGP signature <file>.asc for each .deb
                         (gpg --detach-sign, GPG key from GNUPGHOME).
  rpm <file>...          Embed an OpenPGP signature in each .rpm
                         (rpmsign --addsign, GPG key from GNUPGHOME).
  cosign-image <ref>...  cosign sign an OCI image reference.
                         Every ref must be digest-pinned (@sha256:<64 hex>).
  cosign-blob <file>...  cosign sign-blob each file; writes <file>.sigstore.json
                         (cosign v3.1.6). cosign v2 also prints a base64
                         signature to stdout, saved as <file>.sig.
  verify-image <ref>...  cosign verify an OCI image reference.

Options:
  -Command NAME     command from the list above (required)
  -Targets ...      one or more files or image references (or pass positionally)
  -DryRun           validate keys, tools and targets; print commands; do not sign
  -Help             show this help
  -KeyId ID         GPG key id/fingerprint (8-64 hex digits); default:
                    $env:NGINR_DEB_KEY_ID for deb, $env:NGINR_RPM_KEY_ID for rpm
  -GpgHome DIR      external GNUPGHOME with the secret key; default: $env:GNUPGHOME
  -KeyRef REF       cosign --key value; default: $env:NGINR_COSIGN_KEY_REF.
                    A local file must be outside this repository; a KMS/Vault
                    style reference (scheme://...) is passed through unchanged.
  -PubRef REF       cosign public key for verify-image; default:
                    $env:NGINR_COSIGN_PUB_REF (must be a file outside the repo).

A release key is never committed to this repository. The artifacts produced
here are only as trustworthy as the operator-provided key; this script does
not create, rotate or back up keys. Debian repository metadata signing
(InRelease/Release.gpg) is NOT done here. After signing, regenerate
dist/SHA256SUMS with scripts/release_checksums.py (it also hashes .asc/.sig).
'@ | Write-Host
}

function Fail {
    param([string]$Message)
    [Console]::Error.WriteLine("sign-release: error: $Message")
    exit 2
}

if ($Help) {
    Write-Usage
    exit 0
}
if ([string]::IsNullOrWhiteSpace($Command)) {
    Write-Usage
    exit 2
}

$validCommands = @("deb", "rpm", "cosign-image", "cosign-blob", "verify-image")
if ($validCommands -notcontains $Command) {
    Fail "unknown command: $Command (try -Help)"
}
if (-not $Targets -or $Targets.Count -eq 0) {
    Fail "$Command needs at least one target"
}

$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..")).TrimEnd('\', '/')
$rootWithSep = $root + [IO.Path]::DirectorySeparatorChar

function Get-PathComparison {
    if ($env:OS -eq "Windows_NT") {
        return [StringComparison]::OrdinalIgnoreCase
    }
    return [StringComparison]::Ordinal
}

function Assert-OutsideRepo {
    param([string]$FullPath, [string]$Label)
    $full = [IO.Path]::GetFullPath($FullPath).TrimEnd('\', '/')
    $comparison = Get-PathComparison
    if ($full.Equals($root, $comparison) -or $full.StartsWith($rootWithSep, $comparison)) {
        Fail "$Label resolves inside the repository ($root); use a path outside the checkout"
    }
    return $full
}

function Resolve-ExternalFile {
    param([string]$Ref, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Ref)) {
        Fail "$Label is required (set the environment variable or pass the parameter)"
    }
    if ($Ref -match '^[A-Za-z][A-Za-z0-9+.-]*://') {
        return $Ref
    }
    if (-not (Test-Path -LiteralPath $Ref -PathType Leaf)) {
        Fail "$Label '$Ref' is not an existing file"
    }
    $full = (Resolve-Path -LiteralPath $Ref).Path
    return Assert-OutsideRepo $full $Label
}

function Assert-TargetFile {
    param([string]$Path, [string]$Suffix)
    if ($Path.StartsWith("-")) {
        Fail "target must not start with '-': $Path"
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Fail "not a regular file: $Path"
    }
    if ($Suffix -ne "" -and -not $Path.EndsWith($Suffix, [StringComparison]::OrdinalIgnoreCase)) {
        Fail "expected a $Suffix file, got: $Path"
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Assert-DigestRef {
    param([string]$Ref)
    if ($Ref -notmatch '@sha256:[0-9a-f]{64}$') {
        Fail "image reference must be digest-pinned (@sha256:<64 lowercase hex>): $Ref"
    }
}

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    Write-Host ("+ $Exe " + ($Arguments -join " "))
    if ($DryRun) {
        return
    }
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

function Read-SecretFile {
    param([string]$Path, [string]$Label)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Fail "$Label is not a readable file"
    }
    $full = Assert-OutsideRepo ((Resolve-Path -LiteralPath $Path).Path) $Label
    $line = Get-Content -LiteralPath $full -TotalCount 1
    if ($null -eq $line) { return "" }
    return ([string]$line).TrimEnd("`r")
}

function Set-CosignPassword {
    param([string]$KeyRef)
    if ($KeyRef -match '^[A-Za-z][A-Za-z0-9+.-]*://') {
        return
    }
    $text = Get-Content -LiteralPath $KeyRef -Raw
    if ($text -notmatch 'ENCRYPTED') {
        return
    }
    if (-not [string]::IsNullOrEmpty($env:COSIGN_PASSWORD) -or (Test-Path Env:COSIGN_PASSWORD)) {
        return
    }
    if (-not [string]::IsNullOrWhiteSpace($env:NGINR_COSIGN_PASSWORD_FILE)) {
        $env:COSIGN_PASSWORD = Read-SecretFile $env:NGINR_COSIGN_PASSWORD_FILE "cosign password file"
    } elseif (-not [string]::IsNullOrWhiteSpace($env:NGINR_COSIGN_PASSWORD)) {
        $raw = $env:NGINR_COSIGN_PASSWORD
        if (Test-Path -LiteralPath $raw -PathType Leaf) {
            $env:COSIGN_PASSWORD = Read-SecretFile $raw "NGINR_COSIGN_PASSWORD"
        } else {
            $env:COSIGN_PASSWORD = $raw.TrimEnd("`r", "`n")
        }
    }
    if (-not (Test-Path Env:COSIGN_PASSWORD)) {
        Fail "encrypted cosign key needs COSIGN_PASSWORD or NGINR_COSIGN_PASSWORD"
    }
}

function Get-GpgPassphraseFile {
    param([string]$HomeDir)
    if (-not [string]::IsNullOrWhiteSpace($env:NGINR_GPG_PASSPHRASE_FILE)) {
        if (-not (Test-Path -LiteralPath $env:NGINR_GPG_PASSPHRASE_FILE -PathType Leaf)) {
            Fail "NGINR_GPG_PASSPHRASE_FILE is not a readable file"
        }
        return (Assert-OutsideRepo ((Resolve-Path -LiteralPath $env:NGINR_GPG_PASSPHRASE_FILE).Path) "GPG passphrase file")
    }
    if (-not [string]::IsNullOrWhiteSpace($env:NGINR_GPG_PASSPHRASE)) {
        $passFile = Join-Path $HomeDir ".nginr-passphrase"
        $raw = $env:NGINR_GPG_PASSPHRASE
        if (Test-Path -LiteralPath $raw -PathType Leaf) {
            $raw = (Get-Content -LiteralPath $raw -TotalCount 1)
        }
        [IO.File]::WriteAllText($passFile, $raw.TrimEnd("`r", "`n"))
        return $passFile
    }
    return ""
}

function Resolve-GpgPrereqs {
    param([string]$Format, [string]$Tool, [string]$KeyEnvName, [string]$ToolHint)

    $homeDir = $GpgHome
    if ([string]::IsNullOrWhiteSpace($homeDir)) {
        $homeDir = $env:GNUPGHOME
    }
    if ([string]::IsNullOrWhiteSpace($homeDir)) {
        Fail "$Format signing needs GNUPGHOME or -GpgHome DIR pointing to an external GPG home with the secret key"
    }
    if (-not (Test-Path -LiteralPath $homeDir -PathType Container)) {
        Fail "GPG home '$homeDir' is not a directory"
    }
    $homeDir = Assert-OutsideRepo ((Resolve-Path -LiteralPath $homeDir).Path) "GPG home"

    $id = $KeyId
    if ([string]::IsNullOrWhiteSpace($id)) {
        $id = [Environment]::GetEnvironmentVariable($KeyEnvName)
    }
    if ([string]::IsNullOrWhiteSpace($id)) {
        Fail "$Format signing needs a GPG key id: set $KeyEnvName or pass -KeyId"
    }
    if ($id -notmatch '^[0-9A-Fa-f]{8,64}$') {
        Fail "GPG key id must be 8-64 hex digits (got '$id')"
    }

    foreach ($exe in @("gpg", $Tool)) {
        if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) {
            Fail "$exe CLI is not in PATH ($ToolHint)"
        }
    }

    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $listing = & gpg --homedir $homeDir --batch --list-secret-keys --with-colons -- $id 2>$null
    $code = $LASTEXITCODE
    $ErrorActionPreference = $oldEap
    $text = ($listing | Out-String)
    if ($code -ne 0 -or $text -notmatch '(?m)^(sec|ssb):') {
        Fail "no secret key '$id' found in external GNUPGHOME '$homeDir'"
    }

    return @{ Home = $homeDir; Id = $id }
}

switch ($Command) {
    "deb" {
        $files = @()
        foreach ($target in $Targets) { $files += Assert-TargetFile $target ".deb" }
        $gpg = Resolve-GpgPrereqs "deb" "gpg" "NGINR_DEB_KEY_ID" "GnuPG provides gpg"
        $env:GNUPGHOME = $gpg.Home
        $passFile = Get-GpgPassphraseFile $gpg.Home
        foreach ($file in $files) {
            $signArgs = @("--homedir", $gpg.Home, "--batch", "--yes", "--armor", "--detach-sign",
                "--local-user", $gpg.Id, "--output", "$file.asc", $file)
            if ($passFile -ne "") {
                $signArgs = @("--homedir", $gpg.Home, "--batch", "--yes", "--pinentry-mode", "loopback",
                    "--passphrase-file", $passFile, "--armor", "--detach-sign",
                    "--local-user", $gpg.Id, "--output", "$file.asc", $file)
            }
            Invoke-Native "gpg" $signArgs
            Invoke-Native "gpg" @("--homedir", $gpg.Home, "--batch", "--verify", "$file.asc", $file)
        }
    }
    "rpm" {
        $files = @()
        foreach ($target in $Targets) { $files += Assert-TargetFile $target ".rpm" }
        $gpg = Resolve-GpgPrereqs "rpm" "rpmsign" "NGINR_RPM_KEY_ID" "Fedora: dnf install rpm-sign; Debian/Ubuntu: rpm + rpmsign"
        $env:GNUPGHOME = $gpg.Home
        $passFile = Get-GpgPassphraseFile $gpg.Home
        foreach ($file in $files) {
            $rpmArgs = @("--addsign", "--define", "_gpg_name $($gpg.Id)",
                "--define", "_gpg_path $($gpg.Home)", $file)
            if ($passFile -ne "") {
                if ($passFile -match "\s") { Fail "GPG passphrase file path must not contain whitespace" }
                $showrc = & rpm --showrc 2>$null | Out-String
                if ($showrc -match "_gpg_sign_cmd_extra_args") {
                    $rpmArgs = @("--addsign", "--define", "_gpg_name $($gpg.Id)",
                        "--define", "_gpg_path $($gpg.Home)",
                        "--define", "_gpg_digest_algo sha256",
                        "--define", "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $passFile",
                        $file)
                } else {
                    $rpmArgs = @("--addsign", "--define", "_gpg_name $($gpg.Id)",
                        "--define", "_gpg_path $($gpg.Home)",
                        "--define", "__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor --pinentry-mode loopback --passphrase-file $passFile --digest-algo sha256 -u %{_gpg_name} -sbo %{__signature_filename} %{__plaintext_filename}",
                        $file)
                }
            }
            Invoke-Native "rpmsign" $rpmArgs
        }
    }
    "cosign-image" {
        if ([string]::IsNullOrWhiteSpace($KeyRef)) { $KeyRef = $env:NGINR_COSIGN_KEY_REF }
        $key = Resolve-ExternalFile $KeyRef "cosign key reference (NGINR_COSIGN_KEY_REF or -KeyRef)"
        Set-CosignPassword $key
        if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) { Fail "cosign CLI is not in PATH" }
        foreach ($target in $Targets) {
            Assert-DigestRef $target
            Invoke-Native "cosign" @("sign", "--yes", "--key", $key, $target)
        }
    }
    "cosign-blob" {
        if ([string]::IsNullOrWhiteSpace($KeyRef)) { $KeyRef = $env:NGINR_COSIGN_KEY_REF }
        $key = Resolve-ExternalFile $KeyRef "cosign key reference (NGINR_COSIGN_KEY_REF or -KeyRef)"
        Set-CosignPassword $key
        if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) { Fail "cosign CLI is not in PATH" }
        $files = @()
        foreach ($target in $Targets) { $files += Assert-TargetFile $target "" }
        foreach ($file in $files) {
            $sig = "$file.sig"
            $bundle = "$file.sigstore.json"
            if ($DryRun) {
                Write-Host ("+ cosign sign-blob --yes --key $key --bundle $bundle $file")
                continue
            }
            $output = & cosign sign-blob --yes --key $key --bundle $bundle $file
            $code = $LASTEXITCODE
            if ($code -ne 0) {
                exit $code
            }
            # cosign v3 writes only the bundle. cosign v2 also prints the
            # signature to stdout; keep it only when non-empty.
            $text = (($output | Out-String).Trim())
            if ($text.Length -gt 0) {
                Set-Content -LiteralPath $sig -Value $text -Encoding Ascii
            }
        }
    }
    "verify-image" {
        if ([string]::IsNullOrWhiteSpace($PubRef)) { $PubRef = $env:NGINR_COSIGN_PUB_REF }
        $key = Resolve-ExternalFile $PubRef "cosign public key (NGINR_COSIGN_PUB_REF or -PubRef)"
        if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) { Fail "cosign CLI is not in PATH" }
        foreach ($target in $Targets) {
            Assert-DigestRef $target
            Invoke-Native "cosign" @("verify", "--key", $key, $target)
        }
    }
}
