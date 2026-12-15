<?php
// GET  /api/alerts.php?severity=&type=&status=&q=&from=&to=&page=1&per_page=20   (list, newest first)
// GET  /api/alerts.php?incident=3                                                  (the windows of one incident)
// GET  /api/alerts.php?id=5                                                        (one alert with its type mix)
// POST /api/alerts.php  {"id":5,"status":"Acknowledged"}                            (admin)
require __DIR__ . '/../lib/lib.php';
$m = method('GET', 'POST');
if ($m === 'POST') {
    $u = require_login('admin');
    $b = body();
    if (!in_array($b['status'] ?? '', ['New', 'Acknowledged', 'Resolved'], true) || !isset($b['id'])) { fail('id and valid status required'); }
    $st = db()->prepare('UPDATE alerts SET status = ? WHERE id = ?');
    $st->execute([$b['status'], (int) $b['id']]);
    if ($st->rowCount() === 0) { fail('alert not found', 404); }
    audit($u['username'], 'alert_status', "id={$b['id']} -> {$b['status']}");
    out(['ok' => true]);
}
require_login();
if (isset($_GET['id'])) {
    $st = db()->prepare('SELECT * FROM alerts WHERE id = ?');
    $st->execute([(int) $_GET['id']]);
    $a = $st->fetch();
    if (!$a) { fail('alert not found', 404); }
    $a['type_mix'] = json_decode($a['type_mix'], true);
    $a['incident'] = null;
    if (!empty($a['incident_key'])) {
        $i = db()->prepare('SELECT id, family, start_ts, end_ts, windows, state, peak_severity FROM incidents WHERE incident_key = ?');
        $i->execute([$a['incident_key']]);
        $a['incident'] = $i->fetch() ?: null;
    }
    out($a);
}
$where = []; $args = [];
foreach (['severity' => 'severity', 'type' => 'attack_type', 'status' => 'status', 'family' => 'family'] as $q => $col) {
    if (!empty($_GET[$q])) { $where[] = "$col = ?"; $args[] = $_GET[$q]; }
}
if (!empty($_GET['q'])) {
    $like = '%' . str_replace(['%', '_'], ['\\%', '\\_'], $_GET['q']) . '%';
    $where[] = "(dst_ip LIKE ? ESCAPE '\\' OR attack_type LIKE ? ESCAPE '\\' OR CAST(id AS CHAR) LIKE ? ESCAPE '\\')";
    array_push($args, $like, $like, $like);
}
if (!empty($_GET['from'])) { $where[] = 'window_start >= ?'; $args[] = (int) $_GET['from']; }
if (!empty($_GET['incident'])) {
    $where[] = 'incident_key = (SELECT incident_key FROM incidents WHERE id = ?)'; $args[] = (int) $_GET['incident'];
}
if (!empty($_GET['to'])) { $where[] = 'window_start <= ?'; $args[] = (int) $_GET['to']; }
$w = $where ? 'WHERE ' . implode(' AND ', $where) : '';
$per = max(1, min(100, (int) ($_GET['per_page'] ?? 20)));
$page = max(1, (int) ($_GET['page'] ?? 1));
$cnt = db()->prepare("SELECT COUNT(*) FROM alerts $w"); $cnt->execute($args);
$total = (int) $cnt->fetchColumn();
$off = ($page - 1) * $per;
$st = db()->prepare("SELECT id, window_start, dst_ip, attack_type, family, type_confidence, severity, flagged, flows, status, model_version, detector, incident_key
                     FROM alerts $w ORDER BY window_start DESC, id DESC LIMIT $per OFFSET $off");
$st->execute($args);
out(['total' => $total, 'page' => $page, 'per_page' => $per, 'pages' => (int) ceil($total / $per), 'items' => $st->fetchAll()]);
