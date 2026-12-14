"""Ingest Wazuh alerts from the manager's alerts.json into SQLite.

alerts.json holds one JSON alert per line and is only ever opened read-only.
The byte offset already ingested is stored in the same transaction as the
alerts, so stopping and restarting never skips or duplicates an alert.

Run from the backend folder:
    python -m app.ingester          keep following the file
    python -m app.ingester --once   ingest what is there, then exit
"""

import json
import sqlite3
import sys
import time
from pathlib import Path

from app.config import settings
from app.alert_groups import group_of
from app.db import connect
from app.severity import severity_from_level

HEAD_BYTES = 64  # start of the first alert (its timestamp), enough to spot a new file
POLL_SECONDS = 5


def ingest_once(conn: sqlite3.Connection, path: str | Path) -> int:
    """Read alerts added to `path` since the last call; return how many were inserted."""
    key = str(path)
    row = conn.execute("SELECT offset, head FROM ingest_state WHERE path = ?", (key,)).fetchone()
    offset, saved_head = (row["offset"], row["head"]) if row else (0, b"")

    with open(path, "rb") as f:
        head = f.read(HEAD_BYTES)
        size = f.seek(0, 2)
        # Rotated or truncated: the file is shorter than before, or starts differently.
        if size < offset or not head.startswith(saved_head):
            offset = 0
        f.seek(offset)
        data = f.read()

    # Only take complete lines; a half-written last line waits for the next call.
    complete = data[: data.rfind(b"\n") + 1]
    inserted = 0
    with conn:  # one transaction: alerts and offset are saved together
        for line in complete.splitlines():
            inserted += _insert_alert(conn, line)
        conn.execute(
            "INSERT OR REPLACE INTO ingest_state (path, offset, head) VALUES (?, ?, ?)",
            (key, offset + len(complete), head),
        )
    return inserted


def _insert_alert(conn: sqlite3.Connection, line: bytes) -> int:
    """Insert one alert line; return 1 if stored, 0 if a duplicate or unreadable."""
    try:
        alert = json.loads(line)
        rule = alert["rule"]
        values = (
            alert["id"],
            alert["agent"]["id"],
            alert["timestamp"],
            str(rule["id"]),
            int(rule["level"]),
            rule.get("description", ""),
            json.dumps(rule.get("mitre", {}).get("id", [])),
            severity_from_level(int(rule["level"])),
            line.decode("utf-8"),
            *group_of(alert["agent"]["id"], str(rule["id"]), alert),
        )
    except (ValueError, KeyError, TypeError):
        return 0  # not a usable alert line; skip it rather than stop ingesting
    cursor = conn.execute(
        "INSERT OR IGNORE INTO alerts (wazuh_alert_id, agent_id, timestamp, rule_id, "
        "rule_level, rule_description, mitre_ids, severity, raw_json, group_key, cve) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        values,
    )
    return cursor.rowcount  # 0 when the Wazuh alert id is already stored


def main() -> int:
    """Follow the alerts file from settings, printing how many alerts were added."""
    path = settings.wazuh_alerts_path
    if not path:
        print("Set WAZUH_ALERTS_PATH in backend/.env", file=sys.stderr)
        return 1
    conn = connect(settings.database_path)
    once = "--once" in sys.argv
    try:
        while True:
            try:
                inserted = ingest_once(conn, path)
            except OSError as exc:
                print(f"Cannot read alerts file (is Docker Desktop running?): {exc}",
                      file=sys.stderr)
                if once:
                    return 1
            else:
                if inserted or once:
                    print(f"ingested {inserted} new alert(s)")
                if once:
                    return 0
            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
