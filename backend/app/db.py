"""SQLite connection helper."""

import sqlite3
from pathlib import Path

SCHEMA_FILE = Path(__file__).resolve().parent.parent / "schema.sql"


def connect(path: str | Path) -> sqlite3.Connection:
    """Open the database at `path` and make sure every table exists."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
    return conn
