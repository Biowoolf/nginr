[CmdletBinding()]
param(
    [string]$NginrImage = 'nginr-bench:iter33',
    [string]$PhpImage = 'php:8.3-fpm',
    [int]$Port = 18090,
    [switch]$Keep
)

# Real PHP-FPM smoke test for the working TCP FastCGI path.
# Requires Docker Desktop with Linux containers and the two images above.
# Usage:  powershell -ExecutionPolicy Bypass -File tests\php_fpm\smoke.ps1
# Start from the repository root. The Dockerfiles/stock config probes are in
# tests/php_fpm/conf and are described in docs/php-fpm-status.md.

$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Definition
$repo = Split-Path -Parent (Split-Path -Parent $here)
$www = Join-Path $here 'www'
$pool = Join-Path $here 'php-fpm\pool.conf'
$id = [guid]::NewGuid().ToString('N').Substring(0, 8)
$network = "nginr-php-smoke-net-$id"
$volume = "nginr-php-smoke-run-$id"
$fpm = "nginr-php-smoke-fpm-$id"
$nginr = "nginr-php-smoke-nginr-$id"

function Invoke-Docker([string[]]$DockerArgs) {
    $text = & docker @DockerArgs 2>&1 | Out-String -Width 500
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text.Trim() }
}

function Invoke-Curl([string[]]$CurlArgs) {
    $text = & curl.exe @CurlArgs 2>&1 | Out-String -Width 500
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}

function Start-Nginr([string]$Config) {
    Invoke-Docker -DockerArgs @('rm', '-f', $nginr) | Out-Null
    $started = Invoke-Docker -DockerArgs @(
        'run', '-d', '--name', $nginr, '--network', $network,
        '-p', "127.0.0.1:${Port}:18080",
        '-v', "${here}:/test:ro",
        '-v', "${www}:/var/www/html:ro",
        '-v', "${volume}:/run/php",
        $NginrImage, "/test/conf/$Config"
    )
    Assert-True ($started.Code -eq 0) "nginr container started ($Config)"
    for ($i = 0; $i -lt 15; $i++) {
        $probe = Invoke-Curl -CurlArgs @('-sS', '--max-time', '2', "http://127.0.0.1:${Port}/plain.txt")
        if ($probe.Code -eq 0 -and $probe.Text.Contains('STATIC_OK')) { return }
        Start-Sleep -Seconds 1
    }
    throw "FAIL: nginr does not serve the static probe ($Config)"
}

try {
    Assert-True ([bool](Get-Command docker -ErrorAction SilentlyContinue)) 'docker is on PATH'
    Assert-True ([bool](Get-Command curl.exe -ErrorAction SilentlyContinue)) 'curl.exe is on PATH'

    $r = Invoke-Docker -DockerArgs @('image', 'inspect', $NginrImage)
    Assert-True ($r.Code -eq 0) "image $NginrImage exists"
    $r = Invoke-Docker -DockerArgs @('image', 'inspect', $PhpImage)
    Assert-True ($r.Code -eq 0) "image $PhpImage exists"

    $r = Invoke-Docker -DockerArgs @('network', 'create', $network)
    Assert-True ($r.Code -eq 0) "network $network created"
    $r = Invoke-Docker -DockerArgs @('volume', 'create', $volume)
    Assert-True ($r.Code -eq 0) "volume $volume created"

    $r = Invoke-Docker -DockerArgs @(
        'run', '-d', '--name', $fpm, '--network', $network, '--network-alias', 'php-fpm',
        '-v', "${www}:/var/www/html:ro",
        '-v', "${pool}:/usr/local/etc/php-fpm.d/zz-nginr-test.conf:ro",
        '-v', "${volume}:/run/php",
        $PhpImage
    )
    Assert-True ($r.Code -eq 0) 'PHP-FPM container started'

    $ready = $false
    for ($i = 0; $i -lt 15; $i++) {
        $logs = Invoke-Docker -DockerArgs @('logs', $fpm)
        if ($logs.Text -match 'ready to handle connections') { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    Assert-True $ready 'PHP-FPM reports ready to handle connections'

    foreach ($cfg in @(
        'minimal-tcp.conf', 'safe-tcp.conf', 'split-path.conf',
        'static-index.conf', 'front-controller-plain.conf', 'front-controller-args.conf'
    )) {
        $r = Invoke-Docker -DockerArgs @(
            'run', '--rm', '--network', $network, '--entrypoint', '/src/target/release/nginr',
            '-v', "${here}:/test:ro", $NginrImage, '--test', "/test/conf/$cfg"
        )
        # Do not match the Russian success text here: Windows PowerShell 5.1
        # decodes UTF-8 script literals without BOM using the ANSI code page.
        Assert-True ($r.Code -eq 0 -and $r.Text -match 'nginr:') "nginr --test $cfg"
    }

    $r = Invoke-Docker -DockerArgs @(
        'run', '-d', '--name', $nginr, '--network', $network,
        '-p', "127.0.0.1:${Port}:18080",
        '-v', "${here}:/test:ro",
        '-v', "${www}:/var/www/html:ro",
        '-v', "${volume}:/run/php",
        $NginrImage, '/test/conf/safe-tcp.conf'
    )
    Assert-True ($r.Code -eq 0) 'nginr container started'

    $listening = $false
    for ($i = 0; $i -lt 15; $i++) {
        $probe = Invoke-Curl -CurlArgs @('-sS', '--max-time', '2', "http://127.0.0.1:${Port}/plain.txt")
        if ($probe.Code -eq 0 -and $probe.Text.Contains('STATIC_OK')) { $listening = $true; break }
        Start-Sleep -Seconds 1
    }
    Assert-True $listening 'nginr listens and serves static files'

    $base = "http://127.0.0.1:${Port}"
    $get = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/index.php?x=1")
    Assert-True ($get.Code -eq 0 -and $get.Text.Contains('200 OK')) 'GET /index.php returns 200'
    Assert-True ($get.Text.Contains('PHP_OK ')) 'GET /index.php is executed by PHP-FPM'
    Assert-True ($get.Text.Contains('REQUEST_URI=/index.php?x=1') -and $get.Text.Contains('QUERY_STRING=x=1')) 'query string reaches PHP'
    Assert-True ($get.Text.Contains('SCRIPT_FILENAME=/var/www/html/index.php')) 'SCRIPT_FILENAME is correct'
    Assert-True ($get.Text.ToLowerInvariant().Contains('x-php-test: nginr')) 'PHP response headers pass through'

    $post = Invoke-Curl -CurlArgs @(
        '-sS', '--max-time', '10', '-X', 'POST', '--data', 'a=hello+world&x=7',
        '-H', 'Cookie: sid=abc123', '-H', 'X-Test: marker-value',
        "$base/index.php?x=1&y=two"
    )
    Assert-True ($post.Code -eq 0 -and $post.Text.Contains('POST_A=hello world')) 'POST form body reaches PHP'
    Assert-True ($post.Text.Contains('COOKIE_SID=abc123') -and $post.Text.Contains('HTTP_X_TEST=marker-value')) 'cookie and request header reach PHP'
    Assert-True ($post.Text.Contains('INPUT=a=hello+world&x=7')) 'php://input contains the raw form body'

    $raw = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-X', 'POST', '--data-binary', 'RAW_BODY_123', '-H', 'Content-Type: text/plain', "$base/index.php")
    Assert-True ($raw.Code -eq 0 -and $raw.Text.Contains('INPUT=RAW_BODY_123')) 'php://input contains a raw text/plain body'

    $root = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/")
    Assert-True ($root.Code -eq 0 -and $root.Text.Contains('200 OK') -and $root.Text.Contains('PHP_OK ')) 'GET / executes index.php through the safe exact location'
    Assert-True (-not $root.Text.Contains('<?php')) 'GET / does not expose PHP source'

    $missing = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/foo/bar")
    Assert-True ($missing.Text.Contains('404 Not Found') -and -not $missing.Text.Contains('<?php')) 'unknown non-PHP path is 404 (no source leak)'

    # ROUTE-03: stock index/try_files configs used to return the raw PHP source.
    Start-Nginr 'static-index.conf'
    $index = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/")
    Assert-True ($index.Code -eq 0 -and $index.Text.Contains('PHP_OK ')) 'static-index.conf: GET / executes index.php'
    Assert-True (-not $index.Text.Contains('<?php')) 'static-index.conf: GET / does not expose PHP source'
    $direct = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/index.php?x=1")
    Assert-True ($direct.Code -eq 0 -and $direct.Text.Contains('PHP_OK ') -and -not $direct.Text.Contains('<?php')) 'static-index.conf: GET /index.php executes PHP'
    $static = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/plain.txt")
    Assert-True ($static.Code -eq 0 -and $static.Text.Contains('STATIC_OK') -and -not $static.Text.Contains('<?php')) 'static-index.conf: static file still works'
    $miss = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/missing")
    Assert-True ($miss.Text.Contains('404 Not Found') -and -not $miss.Text.Contains('<?php')) 'static-index.conf: missing file is 404 without source'

    Start-Nginr 'front-controller-plain.conf'
    $root = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/")
    Assert-True ($root.Code -eq 0 -and $root.Text.Contains('PHP_OK ') -and -not $root.Text.Contains('<?php')) 'front-controller-plain.conf: GET / executes index.php'
    $fallback = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/foo/bar?x=1")
    Assert-True ($fallback.Code -eq 0 -and $fallback.Text.Contains('PHP_OK ') -and -not $fallback.Text.Contains('<?php')) 'front-controller-plain.conf: GET /foo/bar reaches PHP'
    $static = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/plain.txt")
    Assert-True ($static.Code -eq 0 -and $static.Text.Contains('STATIC_OK') -and -not $static.Text.Contains('<?php')) 'front-controller-plain.conf: static file still works'

    Start-Nginr 'front-controller-args.conf'
    $root = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/")
    Assert-True ($root.Code -eq 0 -and $root.Text.Contains('PHP_OK ') -and -not $root.Text.Contains('<?php')) 'front-controller-args.conf: GET / executes index.php'
    $fallback = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/foo/bar?x=1&y=two")
    Assert-True ($fallback.Code -eq 0 -and $fallback.Text.Contains('PHP_OK ') -and -not $fallback.Text.Contains('<?php')) 'front-controller-args.conf: GET /foo/bar executes PHP'
    Assert-True ($fallback.Text.Contains('QUERY_STRING=x=1&y=two') -and $fallback.Text.Contains('REQUEST_URI=/foo/bar?x=1&y=two')) 'front-controller-args.conf: fallback preserves the query string'
    $post = Invoke-Curl -CurlArgs @(
        '-sS', '--max-time', '10', '-X', 'POST', '--data', 'a=hello+world&x=7',
        "$base/foo/bar?x=1"
    )
    Assert-True ($post.Code -eq 0 -and $post.Text.Contains('PHP_OK ') -and -not $post.Text.Contains('<?php')) 'front-controller-args.conf: POST fallback executes PHP'
    Assert-True ($post.Text.Contains('REQUEST_METHOD=POST') -and $post.Text.Contains('POST_A=hello world') -and $post.Text.Contains('INPUT=a=hello+world&x=7') -and $post.Text.Contains('QUERY_STRING=x=1')) 'front-controller-args.conf: POST method/body/query survive the fallback'
    $static = Invoke-Curl -CurlArgs @('-sS', '--max-time', '10', '-i', "$base/plain.txt")
    Assert-True ($static.Code -eq 0 -and $static.Text.Contains('STATIC_OK') -and -not $static.Text.Contains('<?php')) 'front-controller-args.conf: static file still works'

    Write-Host 'SMOKE OK'
} finally {
    if ($Keep) {
        Write-Host "Kept: fpm=$fpm nginr=$nginr network=$network volume=$volume port=$Port"
    } else {
        foreach ($name in @($nginr, $fpm)) {
            if ($name) { Invoke-Docker -DockerArgs @('rm', '-f', $name) | Out-Null }
        }
        Invoke-Docker -DockerArgs @('network', 'rm', $network) | Out-Null
        Invoke-Docker -DockerArgs @('volume', 'rm', $volume) | Out-Null
    }
}
