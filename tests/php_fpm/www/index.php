<?php
declare(strict_types=1);

header('Content-Type: text/plain; charset=utf-8');
header('X-Php-Test: nginr');

$input = file_get_contents('php://input');
$server = static fn(string $name): string => (string) ($_SERVER[$name] ?? '');
$method = $server('REQUEST_METHOD');
$posted = [];
if ($method === 'POST' && str_starts_with($server('CONTENT_TYPE'), 'application/x-www-form-urlencoded')) {
    $posted = $_POST;
}

echo "PHP_OK ".PHP_VERSION."\n";
foreach ([
    'REQUEST_METHOD', 'QUERY_STRING', 'REQUEST_URI', 'SCRIPT_NAME', 'SCRIPT_FILENAME',
    'PATH_INFO', 'DOCUMENT_ROOT', 'SERVER_PROTOCOL', 'CONTENT_TYPE', 'CONTENT_LENGTH',
    'HTTP_COOKIE', 'HTTP_X_TEST', 'HTTP_HOST', 'REQUEST_SCHEME', 'HTTPS',
    'GATEWAY_INTERFACE', 'REDIRECT_STATUS', 'SERVER_SOFTWARE', 'SERVER_NAME',
    'REMOTE_ADDR', 'REMOTE_PORT', 'SERVER_ADDR', 'SERVER_PORT', 'REMOTE_USER',
    'HTTP_X_CONDITIONAL', 'REAL_ROOT', 'ALT_SCHEME',
] as $name) {
    echo $name.'='.$server($name)."\n";
}
echo 'HAS_EMPTY_IF_NOT_EMPTY='.(array_key_exists('EMPTY_IF_NOT_EMPTY', $_SERVER) ? '1' : '0')."\n";
echo 'HAS_STATIC_EMPTY='.(array_key_exists('STATIC_EMPTY', $_SERVER) ? '1' : '0')."\n";
echo 'GET_X='.(string) ($_GET['x'] ?? '')."\n";
echo 'POST_A='.(string) ($posted['a'] ?? '')."\n";
echo 'COOKIE_SID='.(string) ($_COOKIE['sid'] ?? '')."\n";
echo 'INPUT='.$input."\n";
