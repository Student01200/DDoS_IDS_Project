<?php
// POST (sensor, header X-Ingest-Key): {"sensor_id","packets","flows","dropped","evictions","model_version","profile","monitoring","mode"}
//      sent every 30 s; stores the last one per sensor.
// GET  (signed-in user): {"now", "offline_after": 90, "sensors": [{..., "age_s", "online"}], "any_online"}
require __DIR__ . '/../lib/lib.php';
const OFFLINE_AFTER = 90;
$m = method('GET', 'POST');
if ($m === 'POST') {
    require_key('ingest_key', 'HTTP_X_INGEST_KEY');
    $b = body();
    $id = (string) ($b['sensor_id'] ?? '');
    if (!preg_match('/^[A-Za-z0-9_.:-]{1,64}$/', $id)) { fail('sensor_id: 1-64 letters, digits, _ . : -'); }
    if (empty($b['model_version'])) { fail('model_version required'); }
    $vals = [time(), max(0, (int) ($b['packets'] ?? 0)), max(0, (int) ($b['flows'] ?? 0)), max(0, (int) ($b['dropped'] ?? 0)),
             max(0, (int) ($b['evictions'] ?? 0)), mb_substr((string) $b['model_version'], 0, 80), mb_substr((string) ($b['profile'] ?? ''), 0, 32),
             (int) !empty($b['monitoring']), ($b['mode'] ?? 'live') === 'replay' ? 'replay' : 'live'];
    $up = db()->prepare('UPDATE sensor_status SET last_seen=?, packets=?, flows=?, dropped=?, evictions=?, model_version=?, profile=?, monitoring=?, mode=? WHERE sensor_id=?');
    $up->execute([...$vals, $id]);
    if ($up->rowCount() === 0) {
        $chk = db()->prepare('SELECT 1 FROM sensor_status WHERE sensor_id=?'); $chk->execute([$id]);
        if (!$chk->fetch()) {
            db()->prepare('INSERT INTO sensor_status(last_seen,packets,flows,dropped,evictions,model_version,profile,monitoring,mode,sensor_id) VALUES(?,?,?,?,?,?,?,?,?,?)')
                ->execute([...$vals, $id]);
        }
    }
    out(['ok' => true], 201);
}
require_login();
$now = time();
$rows = db()->query('SELECT * FROM sensor_status ORDER BY last_seen DESC')->fetchAll();
foreach ($rows as &$r) {
    $r['age_s'] = $now - (int) $r['last_seen'];
    $r['online'] = $r['age_s'] <= OFFLINE_AFTER;
}
unset($r);
out(['now' => $now, 'offline_after' => OFFLINE_AFTER, 'sensors' => $rows, 'any_online' => (bool) array_filter($rows, fn($r) => $r['online'])]);
