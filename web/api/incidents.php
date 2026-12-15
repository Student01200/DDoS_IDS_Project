<?php
// GET  /api/incidents.php?state=open|closed&status=&family=&q=&page=1&per_page=20   (newest first)
// GET  /api/incidents.php?id=3            one incident with the alert windows under it (evidence)
// POST /api/incidents.php {"id":3,"status":"Acknowledged"}   (admin)
require __DIR__ . '/../lib/lib.php';
$m = method('GET', 'POST');
if ($m === 'POST') {
    $u = require_login('admin');
    $b = body();
    if (!in_array($b['status'] ?? '', ['New', 'Acknowledged', 'Resolved'], true) || !isset($b['id'])) { fail('id and valid status required'); }
    $st = db()->prepare('UPDATE incidents SET status = ? WHERE id = ?');
    $st->execute([$b['status'], (int) $b['id']]);
    if ($st->rowCount() === 0) { fail('incident not found', 404); }
    audit($u['username'], 'incident_status', "id={$b['id']} -> {$b['status']}");
    out(['ok' => true]);
}
require_login();
function decode_incident(array $i): array {
    $i['attack_types'] = json_decode($i['attack_types'], true) ?: [];
    $i['detectors'] = $i['detectors'] === '' ? [] : explode(',', $i['detectors']);
    $i['duration_s'] = (int) $i['end_ts'] - (int) $i['start_ts'];
    return $i;
}
if (isset($_GET['id'])) {
    $st = db()->prepare('SELECT * FROM incidents WHERE id = ?');
    $st->execute([(int) $_GET['id']]);
    $i = $st->fetch();
    if (!$i) { fail('incident not found', 404); }
    $al = db()->prepare('SELECT id, window_start, attack_type, family, type_confidence, severity, flagged, flows, sources, packets,
                                type_mix, detector, model_version, status FROM alerts WHERE incident_key = ? ORDER BY window_start, id');
    $al->execute([$i['incident_key']]);
    $wins = $al->fetchAll();
    foreach ($wins as &$w) { $w['type_mix'] = json_decode($w['type_mix'], true); }
    unset($w);
    out(decode_incident($i) + ['alerts' => $wins]);
}
$where = []; $args = [];
foreach (['state' => 'state', 'status' => 'status', 'family' => 'family', 'severity' => 'peak_severity'] as $q => $col) {
    if (!empty($_GET[$q])) { $where[] = "$col = ?"; $args[] = $_GET[$q]; }
}
if (!empty($_GET['q'])) {
    $like = '%' . str_replace(['%', '_'], ['\\%', '\\_'], $_GET['q']) . '%';
    $where[] = "(dst_ip LIKE ? ESCAPE '\\' OR family LIKE ? ESCAPE '\\')";
    array_push($args, $like, $like);
}
if (!empty($_GET['from'])) { $where[] = 'end_ts >= ?'; $args[] = (int) $_GET['from']; }
$w = $where ? 'WHERE ' . implode(' AND ', $where) : '';
$per = max(1, min(100, (int) ($_GET['per_page'] ?? 20)));
$page = max(1, (int) ($_GET['page'] ?? 1));
$cnt = db()->prepare("SELECT COUNT(*) FROM incidents $w"); $cnt->execute($args);
$total = (int) $cnt->fetchColumn();
$off = ($page - 1) * $per;
$st = db()->prepare("SELECT * FROM incidents $w ORDER BY end_ts DESC, id DESC LIMIT $per OFFSET $off");
$st->execute($args);
out(['total' => $total, 'page' => $page, 'per_page' => $per, 'pages' => (int) ceil($total / $per),
     'items' => array_map('decode_incident', $st->fetchAll())]);
