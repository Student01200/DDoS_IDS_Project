<?php
// Public self-registration. The account is created as a *pending viewer*: it cannot sign in until an administrator approves it
// (Settings -> Admin Access Control). Limits: 3 requests per IP per hour, at most 20 pending accounts in total.
require __DIR__ . '/../lib/lib.php';
method('POST');
$b = body();
$name = trim((string) ($b['username'] ?? '')); $pass = (string) ($b['password'] ?? '');
if (!preg_match('/^[A-Za-z0-9_.-]{3,32}$/', $name)) { fail('username: 3-32 letters, digits, . _ -'); }
if (strlen($pass) < 10) { fail('password must be at least 10 characters'); }
if (strlen($pass) > 200) { fail('password is too long'); }
$since = date('Y-m-d H:i:s', time() - 3600);
$n = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action='register' AND ip=? AND created_at >= ?");
$n->execute([client_ip(), $since]);
if ((int) $n->fetchColumn() >= 3) { fail('too many registration requests, try again later', 429); }
if ((int) db()->query("SELECT COUNT(*) FROM users WHERE status='pending'")->fetchColumn() >= 20) { fail('registration is closed until pending requests are reviewed', 429); }
$ex = db()->prepare('SELECT 1 FROM users WHERE username = ?'); $ex->execute([$name]);
if ($ex->fetch()) { fail('username already taken', 409); }
db()->prepare("INSERT INTO users(username, password_hash, role, status) VALUES(?,?,'viewer','pending')")
    ->execute([$name, password_hash($pass, PASSWORD_DEFAULT)]);
audit($name, 'register');
out(['ok' => true, 'status' => 'pending'], 201);
