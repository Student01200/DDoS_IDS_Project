<?php
require __DIR__ . '/../lib/lib.php';
method('POST');
$b = body();
$user = trim((string) ($b['username'] ?? ''));
$pass = (string) ($b['password'] ?? '');
if ($user === '' || $pass === '') { fail('username and password are required'); }
// simple brute-force limit: 5 failed attempts per ip+username in 15 minutes
$since = date('Y-m-d H:i:s', time() - 900);
$n = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action='login_failed' AND ip=? AND username=? AND created_at >= ?");
$n->execute([client_ip(), $user, $since]);
if ((int) $n->fetchColumn() >= 5) { fail('too many failed attempts, try again in 15 minutes', 429); }
$st = db()->prepare('SELECT * FROM users WHERE username = ?');
$st->execute([$user]);
$row = $st->fetch();
if (!$row || !password_verify($pass, $row['password_hash'])) {
    audit($user, 'login_failed');
    fail('invalid username or password', 401);
}
if (($row['status'] ?? 'active') !== 'active') { fail('your account is waiting for administrator approval', 403); }
start_session();
session_regenerate_id(true);
$_SESSION = ['user' => ['id' => (int) $row['id'], 'username' => $row['username'], 'role' => $row['role']],
             'csrf' => bin2hex(random_bytes(24)), 'last' => time()];
db()->prepare('UPDATE users SET last_login = ? WHERE id = ?')->execute([date('Y-m-d H:i:s'), $row['id']]);
audit($user, 'login');
out(['user' => $_SESSION['user'], 'csrf' => $_SESSION['csrf']]);
