-- handleit SQLite schema. Applied on every start; every statement is idempotent.

-- One row per monitored device (Windows agents now, Android later).
CREATE TABLE IF NOT EXISTS devices (
    id          INTEGER PRIMARY KEY,
    agent_id    TEXT UNIQUE,            -- Wazuh agent id, NULL for non-Wazuh devices
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,          -- laptop | phone
    os          TEXT,
    ip          TEXT,
    mac         TEXT,
    source      TEXT NOT NULL,          -- Wazuh agent | Headwind MDM | DNS filter only
    status      TEXT,
    last_seen   TEXT
);

-- One row per Wazuh alert, ingested from the manager's alerts.json.
CREATE TABLE IF NOT EXISTS alerts (
    id               INTEGER PRIMARY KEY,
    wazuh_alert_id   TEXT NOT NULL UNIQUE,   -- dedupe key
    agent_id         TEXT NOT NULL,
    timestamp        TEXT NOT NULL,          -- ISO 8601, as written by Wazuh
    rule_id          TEXT NOT NULL,
    rule_level       INTEGER NOT NULL,       -- 0-15
    rule_description TEXT NOT NULL,
    mitre_ids        TEXT NOT NULL DEFAULT '[]',   -- JSON array, e.g. ["T1543.003"]
    severity         TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    raw_json         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_agent_time ON alerts (agent_id, timestamp);

-- Where the ingester stopped reading each alerts file.
CREATE TABLE IF NOT EXISTS ingest_state (
    path    TEXT PRIMARY KEY,
    offset  INTEGER NOT NULL,   -- bytes already ingested
    head    BLOB NOT NULL       -- first bytes of the file, to detect rotation
);

-- One row per posture change detected by comparing Headwind snapshots.
CREATE TABLE IF NOT EXISTS posture_events (
    id            INTEGER PRIMARY KEY,
    device_number TEXT NOT NULL,      -- Headwind device number, e.g. realphone
    event_type    TEXT NOT NULL,      -- app_installed, device_offline, ...
    rule_id       TEXT NOT NULL,      -- fixed per event type (app/posture.py RULES)
    level         INTEGER NOT NULL,   -- fixed per event type
    severity      TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    timestamp     TEXT NOT NULL,      -- UTC ISO 8601, when the change was detected
    summary       TEXT NOT NULL,      -- from a fixed template
    details_json  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_posture_device_time ON posture_events (device_number, timestamp);

-- The last normalised snapshot of each Headwind device, compared on the next poll.
CREATE TABLE IF NOT EXISTS headwind_snapshots (
    device_number TEXT PRIMARY KEY,
    taken_at      TEXT NOT NULL,
    snapshot_json TEXT NOT NULL      -- {"apps", "android_version", "last_update", "online"}
);

-- Minimal for now; filled in by later tasks.

CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY,
    device_id   INTEGER REFERENCES devices (id),
    opened_at   TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS explanations (
    id          INTEGER PRIMARY KEY,
    alert_id    INTEGER REFERENCES alerts (id),
    incident_id INTEGER REFERENCES incidents (id),
    created_at  TEXT NOT NULL,
    text        TEXT NOT NULL
);
