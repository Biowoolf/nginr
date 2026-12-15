#Requires -Version 5.1
<#
.SYNOPSIS
    COMPAT-01: принятые/отвергаемые stock-подобные конфиги и fail-closed gate.

.DESCRIPTION
    Запускает интеграционный test target `compat` из корня репозитория.
    Дополнительные аргументы передаются в `cargo test` (например, фильтр имени
    теста). Переменная NGINR_COMPAT_BINARY подставляет другой бинарник для
    проверки `nginr --test`; см. tests/compat/README.md.

.EXAMPLE
    pwsh -File scripts/compat/run.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/compat/run.ps1
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]] $CargoTestArgs
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Get-Command cargo -ErrorAction Stop | Out-Null

Push-Location -LiteralPath $repoRoot
try {
    & cargo test --offline --locked --test compat @CargoTestArgs
    $code = $LASTEXITCODE
}
finally {
    Pop-Location
}

exit $code
