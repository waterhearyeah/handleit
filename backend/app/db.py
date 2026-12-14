"""SQLite connection helper."""

import sqlite3
from pathlib import Path

from app.alert_groups import fill_group_keys

SCHEMA_FILE = Path(__file__).resolve().parent.parent / "schema.sql"

# Placeholder tables from the first schema: (table, an old column, a new column).
# schema.sql recreates them with their real columns.
PLACEHOLDER_TABLES = [
    ("posture_events", "kind", "event_type"),
    ("explanations", "alert_id", "cache_key"),
]


def connect(path: str | Path) -> sqlite3.Connection:
    """Open the database at `path` and make sure every table exists."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    for table, old_column, new_column in PLACEHOLDER_TABLES:
        _drop_placeholder(conn, table, old_column, new_column)
    conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
    _add_column(conn, "explanations", "generation_ms", "INTEGER")
    _add_column(conn, "alerts", "group_key", "TEXT")
    _add_column(conn, "alerts", "cve", "TEXT")
    _add_column(conn, "reviews", "settled", "INTEGER NOT NULL DEFAULT 0")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_group_time ON alerts (group_key, timestamp)")
    fill_group_keys(conn)
    return conn


def _add_column(conn: sqlite3.Connection, table: str, column: str, kind: str) -> None:
    """Add a column that a later schema version introduced, to a database made before it."""
    columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
        conn.commit()


def _drop_placeholder(conn: sqlite3.Connection, table: str, old_column: str, new_column: str) -> None:
    """Drop a first-version placeholder table so schema.sql can recreate it.

    Only an empty table with the old columns is dropped; anything else is left alone.
    """
    columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
    if old_column in columns and new_column not in columns:
        if conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0:
            conn.execute(f"DROP TABLE {table}")
            conn.commit()
