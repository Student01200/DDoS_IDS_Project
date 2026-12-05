<?php
// Used by the Python sensor: GET with header X-Ingest-Key -> the settings the admin chose in the UI (window, thresholds, monitoring on/off).
require __DIR__ . '/../lib/lib.php';
method('GET');
require_key('ingest_key', 'HTTP_X_INGEST_KEY');
$s = get_settings();
out(['settings' => array_intersect_key($s, array_flip(['window_s', 'min_flagged', 'high_at', 'medium_at', 'conf_min', 'monitoring_enabled']))]);
