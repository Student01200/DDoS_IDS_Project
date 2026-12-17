<?php
// Used by the Python sensor (not by the browser): POST {"incidents":[...], "alerts":[...], "traffic":[{ts,pps,flows,flagged}]}
// header X-Ingest-Key. Incidents are stored first so each alert can name its incident.
require __DIR__ . '/../lib/lib.php';
method('POST');
require_key('ingest_key', 'HTTP_X_INGEST_KEY');
$b = body();
$alerts = $b['alerts'] ?? []; $traffic = $b['traffic'] ?? []; $incidents = $b['incidents'] ?? [];
if (!is_array($alerts) || !is_array($traffic) || !is_array($incidents) || count($alerts) > 1000 || count($traffic) > 5000
    || count($incidents) > 1000) { fail('bad payload'); }
db()->beginTransaction();
foreach ($incidents as $i) { upsert_incident((array) $i); }
$ids = [];
foreach ($alerts as $a) { $ids[] = insert_alert((array) $a, (string) ($a['source'] ?? 'sensor')); }
$up = db()->prepare(db()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
    ? 'INSERT INTO traffic(ts,pps,flows,flagged) VALUES(?,?,?,?) ON CONFLICT(ts) DO UPDATE SET pps=excluded.pps, flows=excluded.flows, flagged=excluded.flagged'
    : 'INSERT INTO traffic(ts,pps,flows,flagged) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE pps=VALUES(pps), flows=VALUES(flows), flagged=VALUES(flagged)');
foreach ($traffic as $t) { $up->execute([(int) $t['ts'], (float) $t['pps'], (int) $t['flows'], (int) $t['flagged']]); }
db()->commit();
out(['alerts_saved' => count($ids), 'ids' => $ids, 'traffic_saved' => count($traffic), 'incidents_saved' => count($incidents)], 201);
