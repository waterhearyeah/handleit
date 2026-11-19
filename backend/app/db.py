"""SQLite connection helper."""

import sqlite3
from pathlib import Path

SCHEMA_FILE = Path(__file__).resolve().parent.parent / "schema.sql"


def connect(path: str | Path) -> sqlite3.Connection:
    """Open the database at `path` and make sure every table exists."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    _drop_old_posture_table(conn)
    conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
    return conn


def _drop_old_posture_table(conn: sqlite3.Connection) -> None:
    """Drop the first, placeholder posture_events table so schema.sql can recreate it.

    Only an empty table with the old columns is dropped; anything else is left alone.
    """
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(posture_events)")}
    if "kind" in columns and "event_type" not in columns:
        if conn.execute("SELECT COUNT(*) FROM posture_events").fetchone()[0] == 0:
            conn.execute("DROP TABLE posture_events")
            conn.commit()
