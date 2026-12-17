<?php
declare(strict_types=1);
$GLOBALS['cfg'] = require __DIR__ . '/config.php';

// Web requests: never print PHP errors (paths, stack traces) to the browser; answer with JSON the pages can understand.
if (PHP_SAPI !== 'cli') {
    ini_set('display_errors', '0');
    set_exception_handler(function (Throwable $e): void {
        error_log('DDoS Sentry: ' . $e);
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['error' => $e instanceof PDOException
            ? 'database unavailable: is MySQL running and has xampp_setup.bat been run?'
            : 'internal server error']);
    });
}

const SETTING_RULES = [   // key => [min, max, default]  (names match the Python Settings used by the detector)
    'window_s' => [5, 60, 10], 'min_flagged' => [1, 100000, 10], 'high_at' => [1, 10000000, 1000],
    'medium_at' => [1, 10000000, 100], 'conf_min' => [0.5, 1.0, 0.8],
    'monitoring_enabled' => [0, 1, 1], 'session_minutes' => [5, 480, 30], 'log_level' => [0, 2, 1],
];

function cfg(string $k) { return $GLOBALS['cfg'][$k] ?? null; }

function db(): PDO {
    static $pdo = null;
    if ($pdo) { return $pdo; }
    $pdo = new PDO(cfg('db_dsn'), cfg('db_user'), cfg('db_pass'), [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false]);
    return $pdo;
}

/** Portable integer floor of an SQL expression (MySQL and SQLite). */
function sql_floor(string $expr): string {
    return db()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite' ? "CAST(($expr) AS INTEGER)" : "FLOOR($expr)";
}

function out($data, int $code = 200): void {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function fail(string $msg, int $code = 400): void { out(['error' => $msg], $code); }

function body(): array {
    $raw = file_get_contents('php://input');
    if ($raw === '' || $raw === false) { return []; }
    $d = json_decode($raw, true);
    if (!is_array($d)) { fail('body must be valid JSON'); }
    return $d;
}

function client_ip(): string { return $_SERVER['REMOTE_ADDR'] ?? ''; }

function audit(?string $user, string $action, string $detail = ''): void {
    db()->prepare('INSERT INTO audit_log(username, action, detail, ip) VALUES(?,?,?,?)')
        ->execute([$user, $action, mb_substr($detail, 0, 250), client_ip()]);
}

function get_settings(): array {
    $s = [];
    foreach (SETTING_RULES as $k => $r) { $s[$k] = $r[2]; }
    foreach (db()->query('SELECT k, v FROM settings') as $row) {
        if (isset(SETTING_RULES[$row['k']])) { $s[$row['k']] = $row['v'] + 0; }
    }
    return $s;
}

function start_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) { return; }
    session_name('ddos_sentry');
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict', 'path' => '/',
                               'secure' => (!empty($_SERVER['HTTPS']))]);
    session_start();
}

/** Returns the logged-in user array or ends the request with 401. Also enforces the idle timeout and CSRF on writes. */
function require_login(string $role = 'viewer'): array {
    start_session();
    $u = $_SESSION['user'] ?? null;
    if (!$u) { fail('not authenticated', 401); }
    $idle = (int) (get_settings()['session_minutes']) * 60;
    if (time() - ($_SESSION['last'] ?? 0) > $idle) { session_destroy(); fail('session expired', 401); }
    $_SESSION['last'] = time();
    if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
        $sent = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if (!is_string($sent) || !hash_equals($_SESSION['csrf'] ?? '', $sent)) { fail('invalid CSRF token', 403); }
    }
    if ($role === 'admin' && $u['role'] !== 'admin') { fail('admin role required', 403); }
    return $u;
}

function require_key(string $cfgKey, string $header): void {
    $expected = (string) cfg($cfgKey);
    $sent = $_SERVER[$header] ?? '';
    if ($expected === '' || !hash_equals($expected, (string) $sent)) { fail('unauthorised', 401); }
}

function method(string ...$allowed): string {
    $m = $_SERVER['REQUEST_METHOD'];
    if (!in_array($m, $allowed, true)) { header('Allow: ' . implode(', ', $allowed)); fail('method not allowed', 405); }
    return $m;
}

function insert_alert(array $a, string $source): int {
    foreach (['window_start', 'dst_ip', 'attack_type', 'family', 'type_confidence', 'severity', 'flagged', 'flows', 'model_version'] as $k) {
        if (!isset($a[$k]) || $a[$k] === '') { fail("alert missing '$k' (an alert needs its evidence and model_version)"); }
    }
    if (!in_array($a['severity'], ['Low', 'Medium', 'High'], true)) { fail('bad severity'); }
    if (!filter_var($a['dst_ip'], FILTER_VALIDATE_IP)) { fail('bad dst_ip'); }
    if ((int) $a['flagged'] < 1) { fail('alert must be backed by at least one flagged flow'); }
    $mix = is_string($a['type_mix'] ?? null) ? $a['type_mix'] : json_encode($a['type_mix'] ?? new stdClass());
    $det = in_array($a['detector'] ?? 'model', ['model', 'rule'], true) ? ($a['detector'] ?? 'model') : 'model';
    $ik = isset($a['incident_key']) && preg_match('/^[0-9a-f]{8,32}$/', (string) $a['incident_key']) ? $a['incident_key'] : null;
    $st = db()->prepare('INSERT INTO alerts(window_start,dst_ip,attack_type,family,type_confidence,severity,flagged,flows,share,sources,packets,type_mix,model_version,source,detector,incident_key)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
    $st->execute([(int) $a['window_start'], $a['dst_ip'], mb_substr((string) $a['attack_type'], 0, 64), mb_substr((string) $a['family'], 0, 64),
        round((float) $a['type_confidence'], 3), $a['severity'], (int) $a['flagged'], (int) $a['flows'],
        round((float) ($a['share'] ?? 0), 3), (int) ($a['sources'] ?? 0), (int) ($a['packets'] ?? 0), $mix,
        mb_substr((string) $a['model_version'], 0, 80), mb_substr($source, 0, 80), $det, $ik]);
    return (int) db()->lastInsertId();
}

/** Insert or update an incident sent by the sensor (it sends the latest state each time it changes). */
function upsert_incident(array $i): void {
    foreach (['incident_key', 'dst_ip', 'family', 'start', 'end', 'windows', 'peak_flagged', 'peak_severity'] as $k) {
        if (!isset($i[$k]) || $i[$k] === '') { fail("incident missing '$k'"); }
    }
    if (!preg_match('/^[0-9a-f]{8,32}$/', (string) $i['incident_key'])) { fail('bad incident_key'); }
    if (!filter_var($i['dst_ip'], FILTER_VALIDATE_IP)) { fail('bad incident dst_ip'); }
    if (!in_array($i['peak_severity'], ['Low', 'Medium', 'High'], true)) { fail('bad incident severity'); }
    $state = ($i['status'] ?? 'open') === 'closed' ? 'closed' : 'open';
    $types = json_encode(is_array($i['attack_types'] ?? null) ? $i['attack_types'] : new stdClass());
    $dets = implode(',', array_filter(array_map(fn($d) => in_array($d, ['model', 'rule'], true) ? $d : null, (array) ($i['detectors'] ?? []))));
    $vals = [mb_substr((string) $i['family'], 0, 64), (int) $i['start'], (int) $i['end'], (int) $i['windows'], (int) $i['peak_flagged'],
             $i['peak_severity'], $types, $dets, $state];
    $up = db()->prepare('UPDATE incidents SET family=?, start_ts=?, end_ts=?, windows=?, peak_flagged=?, peak_severity=?, attack_types=?, detectors=?, state=? WHERE incident_key=?');
    $up->execute([...$vals, $i['incident_key']]);
    if ($up->rowCount() === 0) {
        $chk = db()->prepare('SELECT 1 FROM incidents WHERE incident_key = ?'); $chk->execute([$i['incident_key']]);
        if (!$chk->fetch()) {
            db()->prepare('INSERT INTO incidents(family,start_ts,end_ts,windows,peak_flagged,peak_severity,attack_types,detectors,state,incident_key,dst_ip)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?)')->execute([...$vals, $i['incident_key'], $i['dst_ip']]);
        }
    }
}
