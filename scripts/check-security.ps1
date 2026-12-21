<#
.SYNOPSIS
    Проверки безопасности nginr: unsafe в src, cargo audit, Semgrep (по желанию)
    и напоминание про SonarQube.

.DESCRIPTION
    Запуск из любого каталога:
        pwsh -File scripts/check-security.ps1
        powershell -File scripts/check-security.ps1 -SkipSemgrep

    unsafe: ищет конструкции unsafe в src\**\*.rs после снятия комментариев
    и строковых литералов. Слово unsafe в комментарии или строке не считается.
    cargo audit: локальный cargo-audit, если он есть в PATH, иначе Docker-образ
    nginr-audit из docker\audit\Dockerfile. Нужна сеть (база RustSec).
    Semgrep: необязательный шаг в Docker; -SkipSemgrep или отсутствие docker
    его пропускают. SonarQube здесь не запускается, только напоминание.

    Код возврата 0 — выполненные проверки прошли, 1 — есть замечания или
    проверка не смогла выполниться. Секреты не требуются и не печатаются.
#>
param(
    [switch]$SkipUnsafe,
    [switch]$SkipAudit,
    [switch]$SkipSemgrep,
    [switch]$AuditOnly
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$failed = $false

if ($AuditOnly) {
    $SkipUnsafe = $true
    $SkipSemgrep = $true
}

function Test-Tool([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

if (-not $SkipUnsafe) {
    Write-Host "unsafe в src"
    $src = Join-Path $root "src"
    $hits = @()
    if (-not (Test-Path $src)) {
        Write-Host "unsafe: каталог src не найден"
        $failed = $true
    } else {
        $files = Get-ChildItem -Path $src -Recurse -File -Filter "*.rs" | Sort-Object FullName
        foreach ($file in $files) {
            $lines = @(Get-Content -Path $file.FullName -Encoding UTF8)
            for ($i = 0; $i -lt $lines.Count; $i++) {
                $line = [string]$lines[$i]
                $code = $line
                $comment = $code.IndexOf("//")
                if ($comment -ge 0) {
                    $code = $code.Substring(0, $comment)
                }
                $code = [regex]::Replace($code, '"([^"\\]|\\.)*"', '""')
                if ($code -cmatch '\bunsafe\s*(\{|fn\b|impl\b|trait\b|extern\b)') {
                    $relative = $file.FullName.Substring($root.Length + 1)
                    $hits += ("{0}:{1}: {2}" -f $relative, ($i + 1), $line.Trim())
                }
            }
        }
        if ($hits.Count -gt 0) {
            Write-Host "найден unsafe-код в src (запрещено; #![forbid(unsafe_code)] допустим):"
            foreach ($hit in $hits) { Write-Host "  $hit" }
            $failed = $true
        } else {
            Write-Host "unsafe в src не найден"
        }
    }
}

if (-not $SkipAudit) {
    Write-Host "cargo audit"
    if (Test-Tool "cargo-audit") {
        & cargo audit
        if ($LASTEXITCODE -ne 0) {
            Write-Host "cargo audit: код $LASTEXITCODE (уязвимости или ошибка аудита)"
            $failed = $true
        }
    } elseif (-not (Test-Tool "docker")) {
        Write-Host "cargo audit: нет cargo-audit в PATH и нет docker — проверка не выполнена"
        $failed = $true
    } else {
        $auditDir = Join-Path (Join-Path $root "docker") "audit"
        if (-not (Test-Path (Join-Path $auditDir "Dockerfile"))) {
            Write-Host "cargo audit: нет docker\audit\Dockerfile — проверка не выполнена"
            $failed = $true
        } else {
            Write-Host "cargo audit: образ nginr-audit из docker\audit\Dockerfile"
            docker build -t "nginr-audit" $auditDir
            if ($LASTEXITCODE -ne 0) {
                Write-Host "cargo audit: не удалось собрать образ nginr-audit"
                $failed = $true
            } else {
                # advisory-db не монтируем в named volume: на Docker Desktop/WSL
                # git внутри такого тома падает с "Device or resource busy".
                # База обновляется в контейнере и удаляется вместе с --rm.
                docker run --rm `
                    -v "${root}:/src" `
                    -v "nginr-cargo-audit-registry:/usr/local/cargo/registry" `
                    -v "nginr-cargo-audit-git:/usr/local/cargo/git" `
                    nginr-audit
                if ($LASTEXITCODE -ne 0) {
                    Write-Host "cargo audit: код $LASTEXITCODE (уязвимости или ошибка аудита)"
                    $failed = $true
                }
            }
        }
    }
}

if (-not $SkipSemgrep) {
    Write-Host "semgrep (необязательно)"
    # MD5 нужен APR1 и CRAM-MD5. temp_dir — штатные временные каталоги.
    # args_os — разбор CLI. urllib в стенде ходит на локальные URL.
    if (-not (Test-Tool "docker")) {
        Write-Host "semgrep пропущен: docker не найден (необязательный шаг)"
    } else {
        docker run --rm `
            -v "${root}:/src" `
            semgrep/semgrep `
            semgrep scan --config p/rust --config p/security-audit --error --metrics=off --exclude raw --exclude target --exclude-rule rust.lang.security.insecure-hashes.insecure-hashes --exclude-rule rust.lang.security.temp-dir.temp-dir --exclude-rule rust.lang.security.args-os.args-os --exclude-rule python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected /src
        if ($LASTEXITCODE -ne 0) {
            Write-Host "semgrep: код $LASTEXITCODE (замечания или ошибка сканирования)"
            $failed = $true
        }
    }
}

if (-not $AuditOnly) {
    if ($env:SONAR_HOST_URL -and $env:SONAR_TOKEN) {
        Write-Host "SonarQube: SONAR_HOST_URL и SONAR_TOKEN заданы — полный прогон: scripts/analyze.ps1"
    } else {
        Write-Host "SonarQube: задайте SONAR_HOST_URL и SONAR_TOKEN для scripts/analyze.ps1 (здесь Sonar не запускается)"
    }
}

if ($failed) {
    Write-Host "security: есть непройденные проверки"
    exit 1
}
Write-Host "security: выполненные проверки пройдены"
exit 0
