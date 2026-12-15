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
    [string]$RunDir = "",
    [ValidateSet("container", "host")]
    [string]$Upstream = "container",
    [ValidateRange(0, 2147483647)]
    [int]$WarmupSeconds = 10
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

function Wait-DockerTcp([string]$Container, [int]$Port, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $code = "import socket,sys; s=socket.socket(); s.settimeout(1); rc=s.connect_ex(('127.0.0.1',$Port)); s.close(); sys.exit(0 if rc==0 else 1)"
    while ((Get-Date) -lt $deadline) {
        cmd /c "docker exec $Container python3 -c `"$code`" > NUL 2>&1"
        if ($LASTEXITCODE -eq 0) { return $true }
        Start-Sleep -Milliseconds 250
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

# По умолчанию все стендовые апстримы работают в отдельном контейнере
# nginr-upstream на user-defined сети: контейнеры nginx/nginr ходят к нему
# по Docker DNS, без churn TCP-соединений через host gateway/NAT (именно он
# после ~15-27k холодных connect давал 502/read timeout даже на nginx).
# -Upstream host возвращает прежний режим с Python-процессом на хосте.
$network = "nginr-compare-net"
$upstreamHost = $gateway
if ($Upstream -eq "container") {
    $upstreamHost = "nginr-upstream"
    cmd /c "docker network inspect $network > NUL 2>&1"
    if ($LASTEXITCODE -ne 0) {
        cmd /c "docker network create $network > NUL 2>&1"
        if ($LASTEXITCODE -ne 0) { throw "не создана Docker-сеть $network" }
    }
    cmd /c "docker rm -f nginr-upstream > NUL 2>&1" | Out-Null

    # Внутри образа nginr-bench есть python3 (bookworm), но нет h2.
    # Монтируем только три pure-Python пакета h2/hpack/hyperframe с хоста.
    $h2Raw = & python -c "import h2,hpack,hyperframe,os,json; print(json.dumps({m: os.path.dirname(__import__(m).__file__) for m in ('h2','hpack','hyperframe')}))"
    if ($LASTEXITCODE -ne 0 -or -not $h2Raw) { throw "не найдены python-пакеты h2/hpack/hyperframe на хосте" }
    $h2Dirs = $h2Raw | ConvertFrom-Json
    $h2MountArgs = "-v `"$($h2Dirs.h2):/pylibs/h2:ro`" -v `"$($h2Dirs.hpack):/pylibs/hpack:ro`" -v `"$($h2Dirs.hyperframe):/pylibs/hyperframe:ro`""
    $upLog = Join-Path $run "upstream-docker.txt"
    $upCmd = "docker run -d --name nginr-upstream --network $network --entrypoint python3 -e PYTHONPATH=/pylibs -v `"$($root)\scripts:/repo/scripts:ro`" -v `"$($root)\configs\compare\www:/repo/configs/compare/www:ro`" $h2MountArgs `"$Image`" /repo/scripts/compare_backends.py serve > `"$upLog`" 2>&1"
    cmd /c $upCmd
    if ($LASTEXITCODE -ne 0) {
        Write-Host (Read-Tail $upLog)
        throw "docker run nginr-upstream"
    }
    if (-not (Wait-DockerTcp "nginr-upstream" 19080 30)) {
        $upstreamLog = Join-Path $run "upstream-docker.log"
        cmd /c "docker logs nginr-upstream > `"$upstreamLog`" 2>&1" | Out-Null
        Write-Host (Read-Tail $upstreamLog)
        throw "nginr-upstream не слушает 19080"
    }
    # nginr не принимает DNS-имя в proxy_pass (нужен IP или upstream),
    # поэтому в конфиги подставляем IP контейнера в общей Docker-сети.
    $ipFile = Join-Path $run "upstream-ip.txt"
    cmd /c "docker inspect -f `"{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}`" nginr-upstream > `"$ipFile`" 2>&1"
    $upstreamHost = (Get-Content $ipFile -Raw).Trim()
    if ($upstreamHost -notmatch '^\d+\.\d+\.\d+\.\d+$') { throw "не получен IPv4 nginr-upstream: $upstreamHost" }
}

function Write-Bench([string]$Source, [string]$Dest, [bool]$SilenceAccessLog = $false) {
    $text = [System.IO.File]::ReadAllText($Source).Replace("`r", "")
    $text = $text -replace "listen 127\.0\.0\.1:1808[01]", "listen 0.0.0.0:8080"
    $text = $text -replace "127\.0\.0\.1:1908", "${upstreamHost}:1908"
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
if ($Upstream -eq "container") {
    $upstreamNote = "Апстримы в отдельном Docker-контейнере ``nginr-upstream`` в сети ``$network``; nginx и nginr ходят к нему по IP контейнера, без host gateway NAT. Обоим серверам одинаково расширены эфемерные порты и включён tcp_tw_reuse, чтобы холодный proxy/apps не упирался в TIME_WAIT клиентской стороны контейнера."
    $networkArg = "--network $network "
} else {
    $upstreamNote = "Апстримы на хосте, оба контейнера ходят на $gateway."
    $networkArg = ""
}
# Холодный proxy и apps открывают новое TCP-соединение к апстриму на каждый
# запрос. В Linux-контейнере стандартный диапазон эфемерных портов (~28k) и
# TIME_WAIT исчерпываются за 20-60с даже при исправном апстриме: в iter12
# diagnose nginr apps получил 1444 быстрых 502 в последнюю секунду после ~31k
# соединений, а nginx был чуть ниже порога. Это ограничение клиентской стороны
# контейнера, а не ошибка сервера; обоим серверам выдаём одинаковые sysctl.
$sysctlArg = "--sysctl net.ipv4.tcp_tw_reuse=1 --sysctl `"net.ipv4.ip_local_port_range=1024 65535`" "
$warmupNote = if ($WarmupSeconds -gt 0) {
    " Перед каждым Locust-измерением выполнялся warm-up ${WarmupSeconds} с теми же пользователями (не входит в отчёт), одинаково для обоих серверов; в отчёт идут только ${Seconds} с после него."
} else { "" }
$note = "Оба сервера в Docker. nginx — образ ``nginx:stable`` ($version). nginr — образ ``$Image`` ($imageMode), тот же проброс порта на хост. Сценарии: $scenarioText. $upstreamNote$warmupNote Бинарник nginx в репозиторий не копировался. Режим журналирования: nginr ``RUST_LOG=$RustLog``, nginx: $nginxAccess.$missingText"
$notePath = Join-Path $run "note.md"
Write-Lf $notePath $note

$backend = $null
if ($Upstream -eq "host") {
    $backend = Start-Process -FilePath python -ArgumentList @(
        (Join-Path $root "scripts\compare_backends.py"), "serve"
    ) -WorkingDirectory $root -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $run "backends.out") `
        -RedirectStandardError (Join-Path $run "backends.err")
    Start-Sleep -Seconds 1
}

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
        cmd /c "docker run -d --name nginr-ngx $networkArg$sysctlArg--entrypoint nginx -p 127.0.0.1:${nginxPort}:8080 -v `"${compareDir}:/compare:ro`" -v `"${bench}:/bench:ro`" nginx:stable -g `"daemon off;`" -e /dev/stderr -c /bench/$name.nginx.conf > `"$idFile`" 2>&1"
        if ($LASTEXITCODE -ne 0) {
            Write-Host (Read-Tail $idFile)
            throw "docker run nginx $name"
        }
        cmd /c "docker run -d --name nginr-app $networkArg$sysctlArg-e RUST_LOG=$RustLog -w /compare -p 127.0.0.1:${nginrPort}:8080 -v `"${compareDir}:/compare:ro`" -v `"${bench}:/bench:ro`" `"$Image`" /bench/$name.nginr.conf > `"$idFile`" 2>&1"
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
            if ($name -eq "mail" -and $Upstream -eq "container") {
                # Mail открывает новое TCP-соединение на greeting; published-port
                # path Docker Desktop после ~26.8k соединений даёт лавину ошибок
                # обоим серверам. Гоняем load-клиент внутри той же Docker-сети
                # прямо к nginr-ngx:8080 / nginr-app:8080, без host-порта.
                $loadLog = Join-Path $run "$name-load-docker.log"
                $loadCmd = "docker run --rm --name nginr-load-mail --network $network --entrypoint python3 -e PYTHONPATH=/pylibs -v `"$($root)\scripts:/repo/scripts:ro`" -v `"$($root)\configs\compare\www:/repo/configs/compare/www:ro`" -v `"${run}:/run`" $h2MountArgs `"$Image`" /repo/scripts/compare_backends.py load --scenario mail --nginx-host nginr-ngx --nginr-host nginr-app --nginx-port 8080 --nginr-port 8080 --seconds $Seconds --users $Users --out /run/$name.json > `"$loadLog`" 2>&1"
                cmd /c $loadCmd
                if ($LASTEXITCODE -ne 0) {
                    Write-Host (Read-Tail $loadLog)
                    throw "load $name in docker network"
                }
                if (-not (Test-Path $rowPath)) { throw "load ${name}: нет $rowPath" }
            } else {
                & python (Join-Path $root "scripts\compare_backends.py") load `
                    --scenario $name --nginx-port $nginxPort --nginr-port $nginrPort `
                    --seconds $Seconds --users $Users --out $rowPath
                if ($LASTEXITCODE -ne 0) { throw "load $name" }
            }
            continue
        }
        $scheme = "http"
        if ($name -eq "tls") { $scheme = "https" }
        foreach ($side in @("nginx", "nginr")) {
            $port = $nginxPort
            if ($side -eq "nginr") { $port = $nginrPort }
            $statusPath = Join-Path $run "$name-$side-status.json"
            if (Test-Path $statusPath) { Remove-Item $statusPath }
            if ($WarmupSeconds -gt 0) {
                # Warm-up одинаков для nginx и nginr и не попадает в отчёт/CSV
                # измерения. Нужен, чтобы стартовый burst (Docker port forward +
                # первый контакт Locust) не превращался в 5-секундные ReadTimeout
                # у nginx (iter9/iter12 diag: 33-35 ошибок в первые 5-10с).
                $warmCsv = Join-Path $run "$name-$side-warmup"
                $warmStatus = Join-Path $run "$name-$side-warmup-status.json"
                if (Test-Path $warmStatus) { Remove-Item $warmStatus }
                $env:NGINR_STATUS_PATH = $warmStatus
                $warmLog = Join-Path $run "$name-$side-warmup.log"
                $warmCmd = "python -m locust -f `"$(Join-Path $root "locust\$name.py")`" --headless -u $Users -r $Users -t `"${WarmupSeconds}s`" --host `"${scheme}://127.0.0.1:${port}`" --csv `"$warmCsv`" --only-summary --stop-timeout 10 --exit-code-on-error 0 > `"$warmLog`" 2>&1"
                cmd /c $warmCmd
                if ($LASTEXITCODE -ne 0) {
                    Write-Host (Read-Tail $warmLog)
                    throw "warmup locust $name $side"
                }
                Write-Host "warm-up $name ${side}: ${WarmupSeconds}s (не входит в отчёт)"
            }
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
    if ($Upstream -eq "container") {
        cmd /c "docker rm -f nginr-upstream > NUL 2>&1" | Out-Null
    }
    Stop-Tree $backend
}
