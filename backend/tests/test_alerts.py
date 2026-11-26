"""Tests for GET /api/alerts (list_alerts): stored alerts, newest first, with filters."""

import json
from datetime import datetime, timezone

import pytest

from app.db import connect
from app.devices import list_alerts
from app.ingester import ingest_once

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
SECURITY_ALERT_KEYS = {"id", "time", "level", "ruleId", "description", "review"}


def alert_line(n: int, hour: int, level: int, agent_id: str = "002", rule_id: str = "60122") -> bytes:
    alert = {"timestamp": f"2026-11-26T{hour:02d}:00:00.000+0000",
             "rule": {"id": rule_id, "level": level, "description": f"Rule {rule_id}"},
             "agent": {"id": agent_id}, "id": f"1795.{n}"}
    return json.dumps(alert).encode() + b"\n"


@pytest.fixture
def conn(tmp_path):
    """Alerts on agent 002 at levels 3, 8 and 12, and one on agent 001."""
    alerts = tmp_path / "alerts.json"
    alerts.write_bytes(alert_line(1, 8, 3) + alert_line(2, 10, 8) + alert_line(3, 9, 12)
                       + alert_line(4, 11, 5, agent_id="001"))
    conn = connect(tmp_path / "test.db")
    ingest_once(conn, alerts)
    return conn


def test_alerts_are_newest_first_and_match_security_alert(conn):
    alerts = list_alerts(conn, now=NOW)

    assert [a["id"] for a in alerts] == ["1795.4", "1795.2", "1795.3", "1795.1"]
    assert SECURITY_ALERT_KEYS <= set(alerts[0])
    assert alerts[0]["deviceId"] == "agent-001"
    assert alerts[0]["timestamp"] == "2026-11-26T11:00:00.000+0000"
    assert alerts[0]["review"] is None


def test_filter_by_device_and_severity(conn):
    assert [a["id"] for a in list_alerts(conn, device_id="agent-002", now=NOW)] == ["1795.2", "1795.3", "1795.1"]
    assert [a["id"] for a in list_alerts(conn, severity="medium", now=NOW)] == ["1795.2"]
    assert [a["id"] for a in list_alerts(conn, device_id="agent-002", severity="high", now=NOW)] == ["1795.3"]


def test_limit(conn):
    assert len(list_alerts(conn, limit=2, now=NOW)) == 2


@pytest.mark.parametrize("kwargs, message", [
    ({"device_id": "hw-realphone"}, "Only Windows devices"),
    ({"severity": "critical"}, "severity must be one of"),
    ({"limit": 0}, "limit must be between"),
    ({"limit": 5000}, "limit must be between"),
])
def test_bad_filters_are_rejected(conn, kwargs, message):
    with pytest.raises(ValueError, match=message):
        list_alerts(conn, now=NOW, **kwargs)
