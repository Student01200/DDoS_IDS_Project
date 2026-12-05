<?php
// usage: php web/tools/init_db.php   (creates tables; for MySQL you can also import sql/schema_mysql.sql)
require __DIR__ . '/../lib/lib.php';
$drv = db()->getAttribute(PDO::ATTR_DRIVER_NAME);
$sql = file_get_contents(__DIR__ . '/../sql/' . ($drv === 'sqlite' ? 'schema_sqlite.sql' : 'schema_mysql.sql'));
if ($drv !== 'sqlite') { $sql = preg_replace('/^(CREATE DATABASE|USE) .*;$/m', '', $sql); }
foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) { db()->exec($stmt); }
echo "schema ready ($drv)\n";
