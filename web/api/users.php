<?php
// Admin only.  GET list | POST {"approve":"username"} activate a self-registered account | POST {"username","password","role"} create | POST {"delete":"username"} delete (not yourself)
require __DIR__ . '/../lib/lib.php';
$m = method('GET', 'POST');
$u = require_login('admin');
if ($m === 'GET') { out(['users' => db()->query('SELECT id, username, role, status, created_at, last_login FROM users ORDER BY id')->fetchAll()]); }
$b = body();
if (isset($b['approve'])) {
    $r = db()->prepare("UPDATE users SET status='active' WHERE username = ? AND status = 'pending'"); $r->execute([$b['approve']]);
    if ($r->rowCount() !== 1) { fail('no pending account with that name', 404); }
    audit($u['username'], 'user_approve', $b['approve']);
    out(['ok' => true]);
}
if (isset($b['delete'])) {
    if ($b['delete'] === $u['username']) { fail('you cannot delete your own account'); }
    $admins = (int) db()->query("SELECT COUNT(*) FROM users WHERE role='admin'")->fetchColumn();
    $t = db()->prepare('SELECT role FROM users WHERE username = ?'); $t->execute([$b['delete']]); $r = $t->fetch();
    if (!$r) { fail('user not found', 404); }
    if ($r['role'] === 'admin' && $admins <= 1) { fail('cannot delete the last admin'); }
    db()->prepare('DELETE FROM users WHERE username = ?')->execute([$b['delete']]);
    audit($u['username'], 'user_delete', $b['delete']);
    out(['ok' => true]);
}
$name = trim((string) ($b['username'] ?? '')); $pass = (string) ($b['password'] ?? ''); $role = $b['role'] ?? 'viewer';
if (!preg_match('/^[A-Za-z0-9_.-]{3,32}$/', $name)) { fail('username: 3-32 letters, digits, . _ -'); }
if (strlen($pass) < 10) { fail('password must be at least 10 characters'); }
if (!in_array($role, ['admin', 'viewer'], true)) { fail('bad role'); }
$ex = db()->prepare('SELECT 1 FROM users WHERE username = ?'); $ex->execute([$name]);
if ($ex->fetch()) { fail('username already exists', 409); }
db()->prepare('INSERT INTO users(username, password_hash, role) VALUES(?,?,?)')->execute([$name, password_hash($pass, PASSWORD_DEFAULT), $role]);
audit($u['username'], 'user_create', "$name ($role)");
out(['ok' => true], 201);
