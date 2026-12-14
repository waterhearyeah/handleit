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
    raw_json         TEXT NOT NULL,
    group_key        TEXT,                   -- see app/alert_groups.py: wazuh:<agent>:<rule> or vuln:<agent>:<package>@<version>
    cve              TEXT                    -- a vulnerability alert's CVE id, else NULL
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

-- One cached Llama explanation per alert pattern (device + Wazuh rule) or posture event.
-- Everything Llama wrote is stored as JSON and shown as plain text, never acted on.
CREATE TABLE IF NOT EXISTS explanations (
    id               INTEGER PRIMARY KEY,
    cache_key        TEXT NOT NULL UNIQUE,  -- wazuh:<agent>:<rule> or headwind:<number>:<event id>
    device_id        TEXT NOT NULL,         -- frontend device id, e.g. agent-002, hw-realphone
    item_id          TEXT NOT NULL,         -- the alert or posture event that was clicked
    model            TEXT NOT NULL,         -- one model in this project: llama3.2:3b
    created_at       TEXT NOT NULL,         -- UTC ISO 8601
    generation_ms    INTEGER,               -- how long Llama took to write it
    explanation_json TEXT NOT NULL,         -- what happened, why it matters, reasons, questions
    answers_json     TEXT,                  -- the user's yes / no / not sure answers
    conclusion_json  TEXT                   -- Llama's follow-up after the answers
);

-- What the household decided about an explained pattern: one current decision each.
-- A pattern is the same as an explanation's: one Wazuh rule on one device, or one posture event.
CREATE TABLE IF NOT EXISTS reviews (
    id                 INTEGER PRIMARY KEY,
    pattern_key        TEXT NOT NULL UNIQUE,   -- same as explanations.cache_key
    device_id          TEXT NOT NULL,          -- frontend device id
    device_name        TEXT NOT NULL,
    explanation_id     INTEGER NOT NULL REFERENCES explanations (id),
    outcome            TEXT NOT NULL CHECK (outcome IN ('hidden', 'watching', 'flagged')),
    reviewed_at        TEXT NOT NULL,          -- UTC ISO 8601
    covered_until      TEXT,                   -- newest Wazuh alert of the rule when reviewed
    daily_average      REAL,                   -- Wazuh alerts per day in the 7 days before reviewing
    settled            INTEGER NOT NULL DEFAULT 0  -- 1: hidden after every mitigation step was ticked
);

-- The tool chosen for each slot on the Customize page; overrides HOST/MOBILE/NETWORK_SOURCE in .env.
CREATE TABLE IF NOT EXISTS source_choices (
    slot       TEXT PRIMARY KEY CHECK (slot IN ('host', 'mobile', 'network')),
    name       TEXT NOT NULL,          -- an adapter name, or 'none'
    chosen_at  TEXT NOT NULL           -- UTC ISO 8601
);

-- ---- Network slot (DNS) ----

-- Every device that has asked the DNS server something, by address.
CREATE TABLE IF NOT EXISTS dns_clients (
    address             TEXT PRIMARY KEY,   -- the address the DNS server sees (a Tailscale IP in the lab)
    name                TEXT,               -- the DNS server's name for it, if any
    first_seen          TEXT NOT NULL,      -- UTC ISO 8601
    last_seen           TEXT NOT NULL,
    failures_since      TEXT,               -- start of the current hour of failed lookups
    failures            INTEGER NOT NULL DEFAULT 0,
    failures_alerted_at TEXT                -- when the last "many failed lookups" event was raised
);

-- One row per DNS event; only events are stored, never the full query log.
CREATE TABLE IF NOT EXISTS dns_events (
    id             INTEGER PRIMARY KEY,
    client_address TEXT NOT NULL,
    event_type     TEXT NOT NULL,      -- dns_blocked_threat, dns_new_client, ... (app/dns.py RULES)
    rule_id        TEXT NOT NULL,
    level          INTEGER NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    timestamp      TEXT NOT NULL,      -- UTC ISO 8601, when it first happened
    domain         TEXT,               -- the site looked up: untrusted text, capped
    summary        TEXT NOT NULL,      -- from a fixed template
    details_json   TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_dns_events_client_time ON dns_events (client_address, timestamp);

-- Where the DNS poller stopped reading the query log.
CREATE TABLE IF NOT EXISTS dns_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Steps of a high alert's mitigation plan that the user ticked as done (app/mitigation.py).
CREATE TABLE IF NOT EXISTS mitigation_steps (
    pattern_key TEXT NOT NULL,   -- same as reviews.pattern_key, e.g. wazuh:002:23506
    step_id     TEXT NOT NULL,   -- an id from mitigation.STEPS
    done_at     TEXT NOT NULL,   -- UTC ISO 8601
    PRIMARY KEY (pattern_key, step_id)
);
