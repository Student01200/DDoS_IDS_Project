-- DDoS Sentry schema for MySQL / MariaDB (XAMPP).  Run:  mysql -u root < web/sql/schema_mysql.sql
CREATE DATABASE IF NOT EXISTS ddos_sentry CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE ddos_sentry;
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin','viewer') NOT NULL DEFAULT 'viewer',
  status ENUM('active','pending') NOT NULL DEFAULT 'active',   -- self-registered accounts stay 'pending' until an admin approves
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_login DATETIME NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS alerts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  window_start BIGINT NOT NULL,                -- epoch seconds, start of the 10 s window
  dst_ip VARCHAR(45) NOT NULL,
  attack_type VARCHAR(64) NOT NULL,            -- e.g. NTP, or 'UDP reflection (type uncertain)'
  family VARCHAR(64) NOT NULL,
  type_confidence DECIMAL(5,3) NOT NULL,
  severity ENUM('Low','Medium','High') NOT NULL,
  flagged INT NOT NULL,                        -- flagged flows in the window (the evidence)
  flows INT NOT NULL,
  share DECIMAL(5,3) NOT NULL,
  sources INT NOT NULL DEFAULT 0,
  packets BIGINT NOT NULL DEFAULT 0,
  type_mix TEXT NOT NULL,                      -- JSON {"NTP": 120, "DNS": 3}
  model_version VARCHAR(80) NOT NULL,          -- no alert without the model (or rule) that produced it
  detector VARCHAR(16) NOT NULL DEFAULT 'model',  -- 'model' (Random Forest) or 'rule' (packet-rate rule)
  incident_key VARCHAR(32) NULL,               -- the incident this window belongs to
  source VARCHAR(80) NOT NULL DEFAULT 'sensor',
  status ENUM('New','Acknowledged','Resolved') NOT NULL DEFAULT 'New',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (window_start), INDEX (severity), INDEX (status), INDEX (attack_type)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS traffic (
  ts BIGINT PRIMARY KEY, pps DOUBLE NOT NULL, flows INT NOT NULL, flagged INT NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS settings (k VARCHAR(64) PRIMARY KEY, v VARCHAR(255) NOT NULL) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS audit_log (
  id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) NULL, action VARCHAR(64) NOT NULL,
  detail VARCHAR(255) NULL, ip VARCHAR(45) NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (action, ip, created_at)
) ENGINE=InnoDB;

-- One incident = consecutive alert windows for the same destination and attack family (closed after 60 s quiet).
CREATE TABLE IF NOT EXISTS incidents (
  id INT AUTO_INCREMENT PRIMARY KEY,
  incident_key VARCHAR(32) NOT NULL UNIQUE,
  dst_ip VARCHAR(45) NOT NULL,
  family VARCHAR(64) NOT NULL,
  start_ts BIGINT NOT NULL, end_ts BIGINT NOT NULL,
  windows INT NOT NULL, peak_flagged INT NOT NULL,
  peak_severity ENUM('Low','Medium','High') NOT NULL,
  attack_types TEXT NOT NULL,                  -- JSON {"NTP": 12, "UDP flood (rate rule)": 3}
  detectors VARCHAR(64) NOT NULL,              -- e.g. "model,rule"
  state ENUM('open','closed') NOT NULL DEFAULT 'open',
  status ENUM('New','Acknowledged','Resolved') NOT NULL DEFAULT 'New',
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX (start_ts), INDEX (state)
) ENGINE=InnoDB;
-- Last heartbeat of each sensor (every 30 s). The dashboard shows "Sensor offline" after 90 s without one.
CREATE TABLE IF NOT EXISTS sensor_status (
  sensor_id VARCHAR(64) PRIMARY KEY,
  last_seen BIGINT NOT NULL,
  packets BIGINT NOT NULL DEFAULT 0, flows BIGINT NOT NULL DEFAULT 0, dropped BIGINT NOT NULL DEFAULT 0,
  evictions BIGINT NOT NULL DEFAULT 0, model_version VARCHAR(80) NOT NULL, profile VARCHAR(32) NOT NULL DEFAULT '',
  monitoring TINYINT NOT NULL DEFAULT 1, mode VARCHAR(16) NOT NULL DEFAULT 'live'
) ENGINE=InnoDB;
