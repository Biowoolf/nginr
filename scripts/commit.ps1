<#
.SYNOPSIS
    Коммит с сообщением в формате Keep a Changelog 1.1.0.

.DESCRIPTION
    Параметры становятся пунктами разделов. Пустые разделы в сообщение не входят.
    Индекс должен быть подготовлен заранее: скрипт не вызывает git add.
    Автор и committer не меняются. Строки Co-authored-by и Signed-off-by не записываются.
    Если такая строка появилась после git commit, скрипт один раз поправляет
    только этот коммит и только пока он не отправлен в upstream.

    Запуск из корня репозитория:

        git add -- CONTRIBUTING.md
        pwsh -File scripts/commit.ps1 -Added "Правило сообщения коммита."
        pwsh -File scripts/commit.ps1 -Added "Первый пункт." -Added "Второй пункт." -Fixed "Обрыв больше не бросает апстрим."

    При запуске через -File каждый пункт передаётся повтором параметра.
    Запятая между кавычками не собирает массив и не должна использоваться.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string[]]$Added,
    [string[]]$Changed,
    [string[]]$Deprecated,
    [string[]]$Removed,
    [string[]]$Fixed,
    [string[]]$Security
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $root

function Test-Bullet([string]$Text) {
    if ($Text -match '(?i)(Co-authored-by|Signed-off-by)\s*:') {
        throw "Пункт сообщения содержит трейлер автора: $Text"
    }
    if ($Text -match '(?i)cursoragent@cursor\.com|Grok Build') {
        throw "Пункт сообщения называет Cursor автором: $Text"
    }
}

function Add-Section(
    [System.Text.StringBuilder]$Body,
    [string]$Title,
    [string[]]$Items
) {
    if (-not $Items) {
        return
    }
    $lines = @($Items | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($lines.Count -eq 0) {
        return
    }
    if ($Body.Length -gt 0) {
        [void]$Body.AppendLine()
    }
    [void]$Body.AppendLine("### $Title")
    [void]$Body.AppendLine()
    foreach ($line in $lines) {
        Test-Bullet $line
        $bullet = $line
        if ($bullet -notmatch '^- ') {
            $bullet = "- $bullet"
        }
        [void]$Body.AppendLine($bullet)
    }
}

function Test-ForbiddenTrailer([string]$Message) {
    return $Message -match '(?im)^(Co-authored-by|Signed-off-by)\s*:.*(Cursor|Grok|cursoragent@cursor\.com)'
}

function Remove-ForbiddenTrailers([string]$Message) {
    $kept = foreach ($line in ($Message -split "`r?`n")) {
        if ($line -match '(?i)^(Co-authored-by|Signed-off-by)\s*:') {
            continue
        }
        $line
    }
    return (($kept -join "`n").TrimEnd() + "`n")
}

$body = New-Object System.Text.StringBuilder
Add-Section $body "Добавлено" $Added
Add-Section $body "Изменено" $Changed
Add-Section $body "Устарело" $Deprecated
Add-Section $body "Удалено" $Removed
Add-Section $body "Исправлено" $Fixed
Add-Section $body "Безопасность" $Security
if ($body.Length -eq 0) {
    throw "Нужен хотя бы один пункт: -Added, -Changed, -Deprecated, -Removed, -Fixed или -Security."
}

$staged = @(git diff --cached --name-only)
if ($LASTEXITCODE -ne 0) {
    throw "git diff --cached завершился с кодом $LASTEXITCODE"
}
if ($staged.Count -eq 0) {
    throw "В индексе нет изменений. Сначала git add."
}
$blocked = @(git diff --cached --name-only --diff-filter=ACMR)
if ($LASTEXITCODE -ne 0) {
    throw "git diff --cached --diff-filter=ACMR завершился с кодом $LASTEXITCODE"
}
foreach ($path in $blocked) {
    if ($path -match '(^|[\\/])\.env$|(^|[\\/])credentials\.json$|(^|[\\/])pki([\\/]|$)|(^|[\\/])target([\\/]|$)') {
        throw "В индексе файл, который не коммитится: $path"
    }
}

foreach ($name in @(
        "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"
    )) {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($value -and $value -match '(?i)cursor|grok|cursoragent') {
        Remove-Item "Env:$name" -ErrorAction SilentlyContinue
    }
}

$message = $body.ToString().TrimEnd() + "`n"
$file = Join-Path ([System.IO.Path]::GetTempPath()) ("nginr-commit-{0}.txt" -f [guid]::NewGuid().ToString("N"))
$utf8 = New-Object System.Text.UTF8Encoding $false
try {
    [System.IO.File]::WriteAllText($file, $message, $utf8)
    git commit -F $file
    if ($LASTEXITCODE -ne 0) {
        throw "git commit завершился с кодом $LASTEXITCODE"
    }
    $actual = git log -1 --format=%B
    if (Test-ForbiddenTrailer $actual) {
        $upstream = git rev-parse --abbrev-ref --symbolic-full-name "@{u}" 2>$null
        $pushed = $false
        if ($LASTEXITCODE -eq 0 -and $upstream) {
            git merge-base --is-ancestor HEAD $upstream 2>$null
            $pushed = $LASTEXITCODE -eq 0
        }
        if ($pushed) {
            throw "В запушенном коммите появился трейлер автора. История не переписывается."
        }
        $clean = Remove-ForbiddenTrailers $actual
        [System.IO.File]::WriteAllText($file, $clean, $utf8)
        git commit --amend -F $file
        if ($LASTEXITCODE -ne 0) {
            throw "git commit --amend завершился с кодом $LASTEXITCODE"
        }
        $actual = git log -1 --format=%B
        if (Test-ForbiddenTrailer $actual) {
            throw "Трейлер автора остался в сообщении коммита."
        }
    }
}
finally {
    if (Test-Path $file) {
        Remove-Item $file -Force
    }
}

Write-Output (git log -1 --format=%B)
