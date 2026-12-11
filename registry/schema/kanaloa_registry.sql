-- Optional persistence table for the Kanaloa registry (MySQL / MariaDB).
-- Rebuild source at start-up only; services never read it (they read the retained MQTT snapshot).
-- Timestamps are UTC.
CREATE TABLE IF NOT EXISTS kanaloa_registry (
  service_id      VARCHAR(96)  NOT NULL PRIMARY KEY,
  sys_id          VARCHAR(96)  NOT NULL,
  role            VARCHAR(16)  NOT NULL,
  domain          VARCHAR(64)  NOT NULL,
  manifest        JSON         NOT NULL,
  manifest_hash   CHAR(16)     NOT NULL,
  status          VARCHAR(16)  NOT NULL,
  first_seen      DATETIME     NOT NULL,
  last_seen       DATETIME     NOT NULL,
  declared_path   VARCHAR(255) NULL,
  host            VARCHAR(64)  NULL,
  last_online_at  DATETIME     NULL,
  last_offline_at DATETIME     NULL
);
