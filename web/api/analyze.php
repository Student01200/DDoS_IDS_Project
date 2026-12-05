<?php
// Browser/admin -> PHP -> Flask (as in the project plan). POST {"flows":[{20 features, src_ip, dst_ip, end}], "store":true}
// PHP forwards the flows to the Flask API, returns Flask's JSON and (store=true) saves the resulting alerts.
require __DIR__ . '/../lib/lib.php';
method('POST');
$u = require_login('admin');
$b = body();
$settings = get_settings();
$payload = ['flows' => $b['flows'] ?? null,
            'settings' => ['window_s' => (int) $settings['window_s'], 'min_flagged' => (int) $settings['min_flagged'],
                           'high_at' => (int) $settings['high_at'], 'medium_at' => (int) $settings['medium_at'],
                           'conf_min' => (float) $settings['conf_min']]];
$ch = curl_init(rtrim((string) cfg('flask_url'), '/') . '/analyze');
curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60,
    CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-API-Key: ' . cfg('flask_key')],
    CURLOPT_POSTFIELDS => json_encode($payload)]);
$res = curl_exec($ch);
$code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
if ($res === false || $code === 0) { fail('detection service (Flask) is unreachable', 503); }   // fail closed: no fabricated result
$data = json_decode($res, true);
if ($code !== 200 || !is_array($data)) { fail('detection service error: ' . ($data['error'] ?? "HTTP $code"), 502); }
$saved = 0;
if (!empty($b['store'])) {
    foreach ($data['alerts'] as $a) { $a['model_version'] = $data['model']; insert_alert($a, 'manual-analyze'); $saved++; }
}
audit($u['username'], 'analyze', "flows={$data['flows']} alerts=" . count($data['alerts']));
$data['alerts_saved'] = $saved;
out($data);
