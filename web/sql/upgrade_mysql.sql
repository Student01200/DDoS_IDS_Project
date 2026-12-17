-- Brings an existing ddos_sentry database (made by an older xampp_setup.bat) up to the current schema.
-- Safe to run many times (MariaDB "IF NOT EXISTS"). New tables come from schema_mysql.sql, which is imported first.
USE ddos_sentry;
ALTER TABLE users  ADD COLUMN IF NOT EXISTS status ENUM('active','pending') NOT NULL DEFAULT 'active' AFTER role;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS detector VARCHAR(16) NOT NULL DEFAULT 'model' AFTER model_version;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_key VARCHAR(32) NULL AFTER detector;
ALTER TABLE alerts ADD INDEX IF NOT EXISTS idx_incident_key (incident_key);
