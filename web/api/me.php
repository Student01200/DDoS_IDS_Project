<?php
require __DIR__ . '/../lib/lib.php';
method('GET');
$u = require_login();
out(['user' => $u, 'csrf' => $_SESSION['csrf'], 'settings' => get_settings()]);
