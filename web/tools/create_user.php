<?php
// usage: php web/tools/create_user.php USERNAME ROLE(admin|viewer)   (asks for the password; no default account exists)
require __DIR__ . '/../lib/lib.php';
if (PHP_SAPI !== 'cli') { exit(1); }
[$_, $user, $role] = array_pad($argv, 3, null);
if (!$user || !in_array($role, ['admin', 'viewer'], true)) { fwrite(STDERR, "usage: php create_user.php USERNAME admin|viewer\n"); exit(1); }
$pass = getenv('DDOS_NEW_PASSWORD') ?: (function () { echo 'Password (min 10 chars): '; return trim((string) fgets(STDIN)); })();
if (strlen($pass) < 10) { fwrite(STDERR, "password too short\n"); exit(1); }
$st = db()->prepare('INSERT INTO users(username, password_hash, role) VALUES(?,?,?)');
$st->execute([$user, password_hash($pass, PASSWORD_DEFAULT), $role]);
echo "user '$user' created with role $role\n";
