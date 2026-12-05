<?php
require __DIR__ . '/../lib/lib.php';
method('POST');
$u = require_login();
audit($u['username'], 'logout');
$_SESSION = [];
session_destroy();
out(['ok' => true]);
