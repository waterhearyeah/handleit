"""Poll Headwind and store posture events (used by the Headwind adapter's collect()).

The FastAPI app polls in the background (app/collector.py). It can also run on
its own from the backend folder:
    python -m app.headwind_poller          keep polling
    python -m app.headwind_poller --once   poll once, then exit
"""

import json
import logging
import sqlite3
import sys
import threading
from datetime import datetime

from app.headwind_client import HeadwindClient
from app.posture import diff, snapshot


def poll_once(conn: sqlite3.Connection, client: HeadwindClient, now: datetime,
              offline_minutes: int) -> int:
    """Fetch every device once, store its snapshot and new events; return the event count."""
    total = 0
    for device in client.search_devices():
        number = device.get("number")
        if not isinstance(number, str) or not number:
            continue
        row = conn.execute(
            "SELECT snapshot_json FROM headwind_snapshots WHERE device_number = ?", (number,)
        ).fetchone()
        old = json.loads(row["snapshot_json"]) if row else None
        new = snapshot(device, now, offline_minutes)
        if old and new["apps"] is None:
            new["apps"] = old.get("apps")  # no app list this time: keep the last known one
        events = diff(old, new, offline_minutes)

        with conn:  # snapshot and its events are saved together, so a restart never repeats them
            for e in events:
                conn.execute(
                    "INSERT INTO posture_events (device_number, event_type, rule_id, level, "
                    "severity, timestamp, summary, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (number, e["event_type"], e["rule_id"], e["level"], e["severity"],
                     now.isoformat(), e["summary"], json.dumps(e["details"])),
                )
            conn.execute(
                "INSERT OR REPLACE INTO headwind_snapshots (device_number, taken_at, snapshot_json) "
                "VALUES (?, ?, ?)",
                (number, now.isoformat(), json.dumps(new)),
            )
        total += len(events)
    return total


if __name__ == "__main__":
    from app.collector import run
    from app.sources.headwind import HeadwindSource

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        run(HeadwindSource(), threading.Event(), once="--once" in sys.argv)
    except KeyboardInterrupt:
        pass
