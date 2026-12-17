<?php
// Dashboard data: status, counters, traffic series, type distribution, recent alerts.
require __DIR__ . '/../lib/lib.php';
method('GET');
require_login();
$now = time();
$hot = $now - 120;   // "Under attack" = an alert window within the last 2 minutes
$last = (int) (db()->query('SELECT COALESCE(MAX(window_start),0) FROM alerts')->fetchColumn());
$day = $now - 86400;
$c = db()->prepare('SELECT COUNT(*) total, SUM(severity=\'High\') high, SUM(severity=\'Medium\') medium, SUM(severity=\'Low\') low,
                           SUM(status=\'New\') new_count FROM alerts WHERE window_start >= ?');
$c->execute([$day]);
$counts = array_map('intval', array_map(fn($v) => $v ?? 0, $c->fetch()));
$t = db()->prepare('SELECT ts, pps, flows, flagged FROM traffic WHERE ts >= ? ORDER BY ts');
$t->execute([$now - 3600]);
$series = $t->fetchAll();
$d = db()->prepare('SELECT attack_type, COUNT(*) n FROM alerts WHERE window_start >= ? GROUP BY attack_type ORDER BY n DESC');
$d->execute([$day]);
$recent = db()->query('SELECT id, window_start, dst_ip, attack_type, family, severity, flagged, status, detector FROM alerts ORDER BY window_start DESC, id DESC LIMIT 8')->fetchAll();
$s = get_settings();
out(['status' => $s['monitoring_enabled'] ? ($last >= $hot ? 'Under attack' : 'Normal') : 'Monitoring disabled',
     'last_alert_at' => $last ?: null, 'alerts_24h' => $counts, 'traffic' => $series,
     'type_distribution' => $d->fetchAll(), 'recent_alerts' => $recent, 'server_time' => $now]);
