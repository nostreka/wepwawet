ALTER TABLE units ADD COLUMN current_health_status TEXT
    CHECK (current_health_status IN ('healthy', 'degraded'));
ALTER TABLE units ADD COLUMN current_health_at TEXT;
ALTER TABLE units ADD COLUMN current_health_services TEXT NOT NULL DEFAULT '[]';
