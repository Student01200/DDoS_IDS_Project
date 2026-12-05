<?php
// GET /api/reports.php?from=EPOCH&to=EPOCH[&format=csv]   aggregated statistics (+ CSV export of the alerts in range)
require __DIR__ . '/../lib/lib.php';
method('GET');
require_login();
$to = (int) ($_GET['to'] ?? time());
$from = (int) ($_GET['from'] ?? ($to - 7 * 86400));
if ($from >= $to) { fail('from must be before to'); }
if (($_GET['format'] ?? '') === 'csv') {
    $st = db()->prepare('SELECT id, window_start, dst_ip, attack_type, family, type_confidence, severity, flagged, flows, status, model_version
                         FROM alerts WHERE window_start BETWEEN ? AND ? ORDER BY window_start');
    $st->execute([$from, $to]);
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="ddos_alerts.csv"');
    $f = fopen('php://output', 'w');
    fputcsv($f, ['id', 'window_start_utc', 'dst_ip', 'attack_type', 'family', 'type_confidence', 'severity', 'flagged_flows', 'flows', 'status', 'model_version']);
    foreach ($st as $r) {
        $r['window_start'] = gmdate('Y-m-d H:i:s', (int) $r['window_start']);
        // neutralise spreadsheet formula injection in text columns
        foreach (['dst_ip', 'attack_type', 'family', 'model_version'] as $k) { if (preg_match('/^[=+\-@]/', $r[$k])) { $r[$k] = "'" . $r[$k]; } }
        fputcsv($f, $r);
    }
    exit;
}
$q = fn(string $sql) => (function () use ($sql, $from, $to) { $s = db()->prepare($sql); $s->execute([$from, $to]); return $s->fetchAll(); })();
$tot = $q('SELECT COUNT(*) alerts, COALESCE(SUM(flagged),0) flagged_flows, COALESCE(SUM(flows),0) flows FROM alerts WHERE window_start BETWEEN ? AND ?')[0];
$tr = $q('SELECT COALESCE(SUM(flows),0) flows, COALESCE(SUM(flagged),0) flagged, COALESCE(AVG(pps),0) avg_pps, COALESCE(MAX(pps),0) peak_pps FROM traffic WHERE ts BETWEEN ? AND ?')[0];
$step = max(1, (int) ceil(($to - $from) / 60));
$fl = sql_floor('(ts - ?) / ?');
$ser = db()->prepare("SELECT $fl AS b, AVG(pps) AS pps, SUM(flows) AS flows, SUM(flagged) AS flagged FROM traffic
                      WHERE ts BETWEEN ? AND ? GROUP BY b ORDER BY b");
$ser->execute([$from, $step, $from, $to]);
$series = array_map(fn($r) => ['t' => $from + (int) $r['b'] * $step, 'pps' => round((float) $r['pps'], 1),
                                'flows' => (int) $r['flows'], 'flagged' => (int) $r['flagged']], $ser->fetchAll());
$fd = sql_floor('(window_start - ?) / 86400');
$day = db()->prepare("SELECT $fd AS d, severity, COUNT(*) n FROM alerts WHERE window_start BETWEEN ? AND ? GROUP BY d, severity ORDER BY d");
$day->execute([$from, $from, $to]);
$by_day = [];
foreach ($day->fetchAll() as $r) { $by_day[(int) $r['d']][$r['severity']] = (int) $r['n']; }
$days = [];
for ($i = 0, $n = (int) ceil(($to - $from) / 86400); $i < min($n, 31); $i++) {
    $d = $by_day[$i] ?? [];
    $days[] = ['start' => $from + $i * 86400, 'High' => $d['High'] ?? 0, 'Medium' => $d['Medium'] ?? 0, 'Low' => $d['Low'] ?? 0];
}
out(['from' => $from, 'to' => $to, 'step' => $step, 'series' => $series, 'by_day' => $days, 'totals' => $tot, 'traffic' => $tr,
     'by_type' => $q('SELECT attack_type, COUNT(*) n FROM alerts WHERE window_start BETWEEN ? AND ? GROUP BY attack_type ORDER BY n DESC'),
     'by_family' => $q('SELECT family, COUNT(*) n FROM alerts WHERE window_start BETWEEN ? AND ? GROUP BY family ORDER BY n DESC'),
     'by_severity' => $q('SELECT severity, COUNT(*) n FROM alerts WHERE window_start BETWEEN ? AND ? GROUP BY severity'),
     'top_targets' => $q('SELECT dst_ip, COUNT(*) n FROM alerts WHERE window_start BETWEEN ? AND ? GROUP BY dst_ip ORDER BY n DESC LIMIT 10')]);
