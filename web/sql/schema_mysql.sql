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
  model_version VARCHAR(80) NOT NULL,          -- no alert without the model that produced it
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
