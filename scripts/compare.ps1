param(
    [switch]$Probe,
    [ValidateSet("info", "warn")]
    [string]$RustLog = "info",

    [string[]]$Scenarios = @(
        "http", "reply", "proxy", "proxy_pooled", "grpc", "apps", "tls",
        "access", "vars", "extra", "acme", "stream", "mail"
    ),
    [ValidateRange(1, 2147483647)]
    [int]$Users = 100,
    [ValidateRange(1, 2147483647)]
    [int]$Seconds = 60,
    [string]$Image = "nginr-bench:latest",
    [switch]$SkipBuild,
    [string]$ReportPath = "",
    [string]$FixesPath = "",
    [string]$RunDir = ""
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $root

$nginxPort = 18080
$nginrPort = 18081
$publishPort = 28080
$allNames = @(
    "http", "reply", "proxy", "proxy_pooled", "grpc", "apps", "tls",
    "access", "vars", "extra", "acme", "stream", "mail"
)

# Имя сценария -> основа имён файлов configs/compare (см. scripts/cases.py).
# Исторические proxy-pooled.*.conf названы с дефисом; bench-копии и locust
# остаются с именем сценария proxy_pooled.
$configStems = @{
    "proxy_pooled" = "proxy-pooled"
}

if ([string]::IsNullOrWhiteSpace($Image)) {
    throw "пустое имя образа -Image"
}

# -Scenarios принимает массив ("proxy","grpc"), одну строку "proxy,grpc" или
# их комбинацию. Имена проверяются здесь, до любых docker-команд; результат
# упорядочен как $allNames и без дубликатов.
$chosen = @()
if ($null -ne $Scenarios) {
    foreach ($item in $Scenarios) {
        foreach ($part in ("$item" -split ",")) {
            $name = $part.Trim().ToLowerInvariant()
            if ($name.Length -eq 0) { continue }
            if ($allNames -notcontains $name) {
                throw "неизвестный сценарий '$($part.Trim())'; допустимы: $($allNames -join ', ')"
            }
            if ($chosen -notcontains $name) { $chosen += $name }
        }
    }
}
if ($chosen.Count -eq 0) {
    throw "не выбран ни один сценарий; допустимы: $($allNames -join ', ')"
}
$selected = @($allNames | Where-Object { $chosen -contains $_ })

# -RunDir необязателен: по умолчанию прежняя общая папка во временном каталоге.
# Относительный RunDir разрешается от корня проекта.
if ([string]::IsNullOrWhiteSpace($RunDir)) {
    $run = Join-Path $env:TEMP "nginr-compare"
} elseif ([System.IO.Path]::IsPathRooted($RunDir)) {
    $run = [System.IO.Path]::GetFullPath($RunDir)
} else {
    $run = [System.IO.Path]::GetFullPath((Join-Path $root $RunDir))
}
New-Item -ItemType Directory -Force -Path $run | Out-Null

function Resolve-RepoPath([string]$Value, [string]$DefaultRelative) {
    if ([string]::IsNullOrWhiteSpace($Value)) {
        return [System.IO.Path]::GetFullPath((Join-Path $root $DefaultRelative))
    }
    if ([System.IO.Path]::IsPathRooted($Value)) {
        return [System.IO.Path]::GetFullPath($Value)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $root $Value))
}

# -ReportPath/-FixesPath независимы: незаданный путь остаётся прежним
# docs\locust-*.md; заданный относительный — относительно корня проекта.
$reportPath = Resolve-RepoPath $ReportPath "docs\locust-report.md"
$fixesPath = Resolve-RepoPath $FixesPath "docs\locust-fixes.md"
if ($reportPath -eq $fixesPath) {
    throw "-ReportPath и -FixesPath указывают на один файл: $reportPath"
}
foreach ($outPath in @($reportPath, $fixesPath)) {
    $outDir = Split-Path -Parent $outPath
    if ($outDir -and -not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    }
}

$env:PYTHONUTF8 = "1"
$env:RUST_LOG = $RustLog

function Write-Lf([string]$Path, [string]$Text) {
    $clean = $Text.Replace("`r", "")
    if (-not $clean.EndsWith("`n")) {
        $clean += "`n"
    }
    [System.IO.File]::WriteAllText($Path, $clean)
}

function Wait-Listen([int]$Port, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $client.Connect("127.0.0.1", $Port)
            return $true
        } catch {
            Start-Sleep -Milliseconds 250
        } finally {
            $client.Dispose()
        }
    }
    return $false
}

function Stop-Tree($proc) {
    if ($null -eq $proc) { return }
    try {
        if (-not $proc.HasExited) {
            cmd /c "taskkill /T /F /PID $($proc.Id) > NUL 2>&1" | Out-Null
        }
    } catch {
    }
}

function Read-Tail([string]$Path) {
    if (-not (Test-Path $Path)) { return "" }
    $lines = Get-Content -Path $Path -Tail 40 -ErrorAction SilentlyContinue
    return ($lines -join "`n")
}

$www = @"
from pathlib import Path
p = Path(r'$root') / 'configs' / 'compare' / 'www'
p.mkdir(parents=True, exist_ok=True)
(p / 'hello.txt').write_bytes(b'hello\n')
(p / 'range.txt').write_bytes(b'abcdefghij')
(p / 'clip.bin').write_bytes(b'clip-body')
"@
$www | python -
if ($LASTEXITCODE -ne 0) { throw "не записаны файлы www" }

& python (Join-Path $root "scripts\compare_backends.py") check
if ($LASTEXITCODE -ne 0) { throw "конфиги сравнения расходятся не только портом" }

$pki = Join-Path $root "configs\compare\pki"
New-Item -ItemType Directory -Force -Path $pki | Out-Null
$opensslLog = Join-Path $run "openssl.txt"
$keyPath = Join-Path $pki "key.pem"
$certPath = Join-Path $pki "cert.pem"
$env:RANDFILE = Join-Path $run "openssl.rnd"
cmd /c "openssl req -x509 -newkey rsa:2048 -keyout `"$keyPath`" -out `"$certPath`" -days 2 -nodes -subj /CN=localhost > `"$opensslLog`" 2>&1"
if ($LASTEXITCODE -ne 0) { throw "openssl не выпустил сертификат" }

$compareDir = Join-Path $root "configs\compare"
$bench = Join-Path $run "bench"
New-Item -ItemType Directory -Force -Path $bench | Out-Null
$vfile = Join-Path $run "nginx-v.txt"

cmd /c "docker rm -f nginr-ngx nginr-app nginr-compare > NUL 2>&1" | Out-Null
cmd /c "docker run --rm --entrypoint nginx nginx:stable -V > `"$vfile`" 2>&1"
if ($LASTEXITCODE -ne 0) { throw "не прочитана версия nginx" }
$gateFile = Join-Path $run "gateway.txt"
cmd /c "docker run --rm --entrypoint getent nginx:stable hosts host.docker.internal > `"$gateFile`" 2>&1"
if ($LASTEXITCODE -ne 0) { throw "нет host.docker.internal" }
$gateway = ((Get-Content $gateFile -Raw) -split "\s+")[0]
if ($gateway -notmatch '^\d+\.\d+\.\d+\.\d+$') { throw "шлюз Docker не IPv4: $gateway" }

function Write-Bench([string]$Source, [string]$Dest, [bool]$SilenceAccessLog = $false) {
    $text = [System.IO.File]::ReadAllText($Source).Replace("`r", "")
    $text = $text -replace "listen 127\.0\.0\.1:1808[01]", "listen 0.0.0.0:8080"
    $text = $text -replace "127\.0\.0\.1:1908", "${gateway}:1908"
    $text = $text -replace "root www;", "root /compare/www;"
    $text = $text -replace "pki/cert\.pem", "/compare/pki/cert.pem"
    $text = $text -replace "pki/key\.pem", "/compare/pki/key.pem"
    $allow = "allow 127.0.0.1;`n            allow 10.0.0.0/8;`n            allow 172.16.0.0/12;`n            allow 192.168.0.0/16;"
    $text = $text.Replace("allow 127.0.0.1;", $allow)
    if ($SilenceAccessLog -and $text -match '(?m)^http\s*\{') {
        $text = $text -replace '(?m)^http\s*\{', "http {`n    access_log off;"
    }
    Write-Lf $Dest $text
}

$modRaw = & python (Join-Path $root "scripts\compare_backends.py") modules --vfile $vfile
if ($LASTEXITCODE -ne 0) { throw "не разобраны модули nginx" }
$mod = $modRaw | ConvertFrom-Json
$skip = @{}
if ($mod.skip) {
    foreach ($prop in $mod.skip.PSObject.Properties) {
        $skip[$prop.Name] = $prop.Value
    }
}
$version = (Select-String -Path $vfile -Pattern "nginx version:" | Select-Object -First 1).Line
if (-not $version) { $version = "nginx" }
$missingText = ""
if ($mod.missing -and @($mod.missing).Count -gt 0) {
    $missingText = " В этой сборке нет модулей: " + (@($mod.missing) -join ", ") + ". Проверки на них не запускались и браком nginr не считаются."
}
$nginxAccess = if ($RustLog -eq "warn") { "access_log off" } else { "access log включён" }
$imageMode = if ($SkipBuild) { "без пересборки (-SkipBuild)" } else { "собран из текущего дерева через docker build" }
$scenarioText = $selected -join ", "
$note = "Оба сервера в Docker. nginx — образ ``nginx:stable`` ($version). nginr — образ ``$Image`` ($imageMode), тот же проброс порта на хост. Сценарии: $scenarioText. Апстримы на хосте, оба контейнера ходят на $gateway. Бинарник nginx в репозиторий не копировался. Режим журналирования: nginr ``RUST_LOG=$RustLog``, nginx: $nginxAccess.$missingText"
$notePath = Join-Path $run "note.md"
Write-Lf $notePath $note

$backend = Start-Process -FilePath python -ArgumentList @(
    (Join-Path $root "scripts\compare_backends.py"), "serve"
) -WorkingDirectory $root -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $run "backends.out") `
    -RedirectStandardError (Join-Path $run "backends.err")
Start-Sleep -Seconds 1

function Stop-Servers {
    cmd /c "docker rm -f nginr-ngx nginr-app > NUL 2>&1" | Out-Null
}

if ($SkipBuild) {
    Write-Host "сборка пропущена (-SkipBuild), используется образ $Image"
} else {
    Write-Host "сборка $Image"
    $buildLog = Join-Path $run "nginr-build.txt"
    cmd /c "docker build -f `"$(Join-Path $root 'docker\bench\Dockerfile')`" -t `"$Image`" `"$root`" > `"$buildLog`" 2>&1"
    if ($LASTEXITCODE -ne 0) {
        Write-Host (Read-Tail $buildLog)
        throw "сборка $Image"
    }
}

try {
    foreach ($name in $selected) {
        Stop-Servers
        $rowPath = Join-Path $run "$name.json"
        if (Test-Path $rowPath) { Remove-Item -Path $rowPath -Force }
        if ($skip.ContainsKey($name)) {
            Write-Host "$name пропущен: нет модуля $($skip[$name])"
            & python (Join-Path $root "scripts\compare_backends.py") skip --scenario $name --module $skip[$name] --out $rowPath
            if ($LASTEXITCODE -ne 0) { throw "skip $name" }
            continue
        }
        Write-Host "сценарий $name"
        $nginxConf = Join-Path $bench "$name.nginx.conf"
        $nginrConf = Join-Path $bench "$name.nginr.conf"
        $configStem = $name
        if ($configStems.ContainsKey($name)) { $configStem = $configStems[$name] }
        Write-Bench (Join-Path $compareDir "$configStem.nginx.conf") $nginxConf ($RustLog -eq "warn")
        Write-Bench (Join-Path $compareDir "$configStem.nginr.conf") $nginrConf
        $idFile = Join-Path $run "$name-docker-id.txt"
        cmd /c "docker rm -f nginr-ngx nginr-app > NUL 2>&1" | Out-Null
        cmd /c "docker run -d --name nginr-ngx --entrypoint nginx -p 127.0.0.1:${nginxPort}:8080 -v `"${compareDir}:/compare:ro`" -v `"${bench}:/bench:ro`" nginx:stable -g `"daemon off;`" -e /dev/stderr -c /bench/$name.nginx.conf > `"$idFile`" 2>&1"
        if ($LASTEXITCODE -ne 0) {
            Write-Host (Read-Tail $idFile)
            throw "docker run nginx $name"
        }
        cmd /c "docker run -d --name nginr-app -e RUST_LOG=$RustLog -w /compare -p 127.0.0.1:${nginrPort}:8080 -v `"${compareDir}:/compare:ro`" -v `"${bench}:/bench:ro`" `"$Image`" /bench/$name.nginr.conf > `"$idFile`" 2>&1"
        if ($LASTEXITCODE -ne 0) {
            Write-Host (Read-Tail $idFile)
            throw "docker run nginr $name"
        }
        if (-not (Wait-Listen $nginxPort 40)) {
            $dockerLog = Join-Path $run "$name-nginx-docker.log"
            cmd /c "docker logs nginr-ngx > `"$dockerLog`" 2>&1" | Out-Null
            Write-Host (Read-Tail $dockerLog)
            throw "nginx не слушает $nginxPort ($name)"
        }
        if (-not (Wait-Listen $nginrPort 40)) {
            $dockerLog = Join-Path $run "$name-nginr-docker.log"
            cmd /c "docker logs nginr-app > `"$dockerLog`" 2>&1" | Out-Null
            Write-Host (Read-Tail $dockerLog)
            throw "nginr не слушает $nginrPort ($name)"
        }
        $probeArgs = @(
            (Join-Path $root "scripts\compare_backends.py"), "probe",
            "--scenario", $name,
            "--nginx-port", "$nginxPort",
            "--nginr-port", "$nginrPort"
        )
        if ($Probe -or $name -eq "stream" -or $name -eq "mail") {
            if ($Probe) {
                & python @probeArgs --row --out $rowPath
            }
        } else {
            & python @probeArgs --out (Join-Path $run "$name-probe.json")
        }
        if ($LASTEXITCODE -ne 0) { throw "probe $name" }
        if ($Probe) {
            if ($name -eq "stream" -or $name -eq "mail") {
                & python @probeArgs --row --out $rowPath
                if ($LASTEXITCODE -ne 0) { throw "probe $name" }
            }
            continue
        }
        if ($name -eq "stream" -or $name -eq "mail") {
            & python (Join-Path $root "scripts\compare_backends.py") load `
                --scenario $name --nginx-port $nginxPort --nginr-port $nginrPort `
                --seconds $Seconds --users $Users --out $rowPath
            if ($LASTEXITCODE -ne 0) { throw "load $name" }
            continue
        }
        $scheme = "http"
        if ($name -eq "tls") { $scheme = "https" }
        foreach ($side in @("nginx", "nginr")) {
            $port = $nginxPort
            if ($side -eq "nginr") { $port = $nginrPort }
            $statusPath = Join-Path $run "$name-$side-status.json"
            if (Test-Path $statusPath) { Remove-Item $statusPath }
            $env:NGINR_STATUS_PATH = $statusPath
            $csv = Join-Path $run "$name-$side"
            & python -m locust -f (Join-Path $root "locust\$name.py") --headless -u $Users -r $Users -t "${Seconds}s" `
                --host "${scheme}://127.0.0.1:${port}" --csv $csv --only-summary --stop-timeout 10 `
                --exit-code-on-error 0
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path "${csv}_stats.csv")) { throw "locust $name $side" }
        }
        & python (Join-Path $root "scripts\compare_backends.py") row `
            --scenario $name `
            --probe (Join-Path $run "$name-probe.json") `
            --nginx-csv (Join-Path $run "$name-nginx_stats.csv") `
            --nginr-csv (Join-Path $run "$name-nginr_stats.csv") `
            --nginx-status (Join-Path $run "$name-nginx-status.json") `
            --nginr-status (Join-Path $run "$name-nginr-status.json") `
            --seconds $Seconds `
            --nginx-history (Join-Path $run "$name-nginx_stats_history.csv") `
            --nginr-history (Join-Path $run "$name-nginr_stats_history.csv") `
            --out $rowPath
        if ($LASTEXITCODE -ne 0) { throw "row $name" }
    }
    & python (Join-Path $root "scripts\compare_backends.py") docs `
        --dir $run --note $notePath `
        --scenarios ($selected -join ",") `
        --users $Users --seconds $Seconds `
        --report $reportPath `
        --fixes $fixesPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Stop-Servers
    Stop-Tree $backend
}
