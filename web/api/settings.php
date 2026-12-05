<?php
// GET -> current settings (any logged-in user).  POST {key: value, ...} -> admin only, validated against SETTING_RULES.
require __DIR__ . '/../lib/lib.php';
$m = method('GET', 'POST');
if ($m === 'GET') { require_login(); out(['settings' => get_settings(), 'rules' => SETTING_RULES]); }
$u = require_login('admin');
$b = body();
$s = array_merge(get_settings(), array_intersect_key($b, SETTING_RULES));
foreach ($b as $k => $v) {
    if (!isset(SETTING_RULES[$k])) { fail("unknown setting '$k'"); }
    if (!is_numeric($v) || $v < SETTING_RULES[$k][0] || $v > SETTING_RULES[$k][1]) { fail("'$k' must be between " . SETTING_RULES[$k][0] . ' and ' . SETTING_RULES[$k][1]); }
}
if ($s['medium_at'] >= $s['high_at']) { fail('medium_at must be lower than high_at'); }
$up = db()->prepare(db()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
    ? 'INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v'
    : 'INSERT INTO settings(k,v) VALUES(?,?) ON DUPLICATE KEY UPDATE v=VALUES(v)');
foreach ($b as $k => $v) { $up->execute([$k, (string) ($v + 0)]); }
audit($u['username'], 'settings', json_encode($b));
out(['settings' => get_settings()]);
