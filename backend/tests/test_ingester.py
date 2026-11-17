"""Tests for the alerts.json ingester, using temporary files and databases."""

import json

import pytest

from app.db import connect
from app.ingester import ingest_once
from app.severity import severity_from_level


def alert_line(n: int, level: int = 5, day: int = 17, mitre: list[str] | None = None) -> bytes:
    """Build one alerts.json line shaped like a real Wazuh alert."""
    rule = {"id": "60122", "level": level, "description": f"Test alert {n}"}
    if mitre:
        rule["mitre"] = {"id": mitre}
    alert = {
        "timestamp": f"2026-11-{day}T10:00:{n:02d}.000+0000",
        "rule": rule,
        "agent": {"id": "001", "name": "studio-laptop"},
        "id": f"17948861{day}.{n}",
    }
    return json.dumps(alert).encode() + b"\n"


def count(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


@pytest.fixture
def alerts_file(tmp_path):
    return tmp_path / "alerts.json"


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "test.db"


@pytest.mark.parametrize(
    "level, expected",
    [(0, "low"), (6, "low"), (7, "medium"), (11, "medium"), (12, "high"), (15, "high")],
)
def test_severity_mapping(level, expected):
    assert severity_from_level(level) == expected


def test_alert_fields_are_stored(alerts_file, db_path):
    alerts_file.write_bytes(alert_line(1, level=12, mitre=["T1543.003"]))
    conn = connect(db_path)

    assert ingest_once(conn, alerts_file) == 1

    row = conn.execute("SELECT * FROM alerts").fetchone()
    assert row["wazuh_alert_id"] == "1794886117.1"
    assert row["agent_id"] == "001"
    assert row["timestamp"] == "2026-11-17T10:00:01.000+0000"
    assert row["rule_id"] == "60122"
    assert row["rule_level"] == 12
    assert row["rule_description"] == "Test alert 1"
    assert json.loads(row["mitre_ids"]) == ["T1543.003"]
    assert row["severity"] == "high"
    assert json.loads(row["raw_json"])["id"] == "1794886117.1"


def test_restarting_twice_inserts_no_duplicates(alerts_file, db_path):
    alerts_file.write_bytes(alert_line(1) + alert_line(2))

    assert ingest_once(connect(db_path), alerts_file) == 2
    assert ingest_once(connect(db_path), alerts_file) == 0  # restart 1
    conn = connect(db_path)  # restart 2
    assert ingest_once(conn, alerts_file) == 0
    assert count(conn) == 2


def test_dedupe_on_wazuh_alert_id(alerts_file, db_path):
    alerts_file.write_bytes(alert_line(1) + alert_line(1) + alert_line(2))
    conn = connect(db_path)

    assert ingest_once(conn, alerts_file) == 2

    # Even with the saved offset lost, re-reading the whole file adds nothing.
    conn.execute("DELETE FROM ingest_state")
    assert ingest_once(conn, alerts_file) == 0
    assert count(conn) == 2


def test_offset_resume_reads_only_new_lines(alerts_file, db_path):
    alerts_file.write_bytes(alert_line(1) + alert_line(2))
    conn = connect(db_path)
    ingest_once(conn, alerts_file)

    with open(alerts_file, "ab") as f:
        f.write(alert_line(3))

    assert ingest_once(conn, alerts_file) == 1
    offset = conn.execute("SELECT offset FROM ingest_state").fetchone()[0]
    assert offset == alerts_file.stat().st_size


def test_half_written_line_waits_for_the_rest(alerts_file, db_path):
    line = alert_line(2)
    alerts_file.write_bytes(alert_line(1) + line[:20])
    conn = connect(db_path)
    assert ingest_once(conn, alerts_file) == 1

    with open(alerts_file, "ab") as f:
        f.write(line[20:])

    assert ingest_once(conn, alerts_file) == 1
    assert count(conn) == 2


def test_rotation_to_a_smaller_file(alerts_file, db_path):
    alerts_file.write_bytes(alert_line(1) + alert_line(2) + alert_line(3))
    conn = connect(db_path)
    ingest_once(conn, alerts_file)

    alerts_file.write_bytes(alert_line(4, day=18))  # new day, file starts again

    assert ingest_once(conn, alerts_file) == 1
    assert count(conn) == 4


def test_rotation_to_a_larger_file(alerts_file, db_path):
    alerts_file.write_bytes(alert_line(1))
    conn = connect(db_path)
    ingest_once(conn, alerts_file)

    # The new file is already longer than the old offset; only its start differs.
    alerts_file.write_bytes(alert_line(4, day=18) + alert_line(5, day=18) + alert_line(6, day=18))

    assert ingest_once(conn, alerts_file) == 3
    assert count(conn) == 4


def test_unreadable_lines_are_skipped(alerts_file, db_path):
    alerts_file.write_bytes(alert_line(1) + b"not json\n" + b'{"id": "x"}\n' + alert_line(2))
    conn = connect(db_path)

    assert ingest_once(conn, alerts_file) == 2
