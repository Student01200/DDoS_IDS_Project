<?php
// GET -> information about the model served by Flask (file, checksum, classes). Read-only; no secrets.
require __DIR__ . '/../lib/lib.php';
method('GET');
require_login();
$ch = curl_init(rtrim((string) cfg('flask_url'), '/') . '/health');
curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5]);
$res = curl_exec($ch);
$code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
if ($res === false || $code !== 200) { out(['online' => false]); }
$d = json_decode($res, true) ?: [];
out(['online' => true, 'file' => $d['file'] ?? null, 'sha256' => $d['sha256'] ?? null,
     'classes' => $d['classes'] ?? [], 'n_features' => count($d['features'] ?? []), 'features' => $d['features'] ?? []]);
