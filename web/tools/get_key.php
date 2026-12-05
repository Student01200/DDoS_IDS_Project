<?php
// usage: php web/tools/get_key.php flask_key|ingest_key   -> prints that value from web/config.local.php (used by the .bat helpers)
if (PHP_SAPI !== 'cli') { exit(1); }
$k = $argv[1] ?? '';
if (!in_array($k, ['flask_key', 'ingest_key'], true)) { fwrite(STDERR, "usage: get_key.php flask_key|ingest_key\n"); exit(1); }
$f = __DIR__ . '/../config.local.php';
if (!is_file($f)) { fwrite(STDERR, "web/config.local.php not found - run xampp_setup.bat first\n"); exit(1); }
$c = require $f;
if (empty($c[$k])) { fwrite(STDERR, "$k is empty in config.local.php\n"); exit(1); }
echo $c[$k];
