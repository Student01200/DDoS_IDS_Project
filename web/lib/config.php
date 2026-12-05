<?php
// Configuration. Override any value in web/config.local.php (not committed) or with environment variables.
$local = __DIR__ . '/../config.local.php';
$cfg = [
    // XAMPP / MySQL (default):  mysql:host=127.0.0.1;dbname=ddos_sentry;charset=utf8mb4
    'db_dsn'      => getenv('DDOS_DB_DSN')  ?: 'mysql:host=127.0.0.1;dbname=ddos_sentry;charset=utf8mb4',
    'db_user'     => getenv('DDOS_DB_USER') ?: 'root',
    'db_pass'     => getenv('DDOS_DB_PASS') ?: '',
    'flask_url'   => getenv('DDOS_FLASK_URL') ?: 'http://127.0.0.1:5000',
    'flask_key'   => getenv('DDOS_API_KEY') ?: '',          // same key as the Flask service
    'ingest_key'  => getenv('DDOS_INGEST_KEY') ?: '',       // key used by the Python sensor to POST alerts
    'session_minutes' => 30,
    'allow_origin' => '',                                   // same-origin only unless set
];
if (is_file($local)) { $cfg = array_merge($cfg, require $local); }
return $cfg;
