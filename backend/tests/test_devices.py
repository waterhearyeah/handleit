"""Tests for the /api/devices builders. No Wazuh and no real database needed."""

import json
import re
from datetime import datetime, timezone

import httpx
import pytest

from app.db import connect
from app.devices import (
    alert_counts,
    last_seen,
    mock_android_devices,
    recent_alerts,
    windows_device,
)
from app.ingester import ingest_once
from app.wazuh_client import Agent, WazuhClient

NOW = datetime(2026, 11, 17, 12, 0, 0, tzinfo=timezone.utc)
AGENT = Agent("001", "monitor1", "192.168.1.12", "active", "Microsoft Windows 11 Home",
              "10.0.26200", "2026-11-17T11:59:30+00:00")
# Every field of the frontend `Device` type, plus the two phase 3 additions.
DEVICE_KEYS = {"id", "name", "kind", "os", "ip", "mac", "status", "source", "lastSeen",
               "position", "alerts", "alertCounts", "mock"}


def alert_line(n: int, timestamp: str, level: int, agent_id: str = "001") -> bytes:
    alert = {
        "timestamp": timestamp,
        "rule": {"id": "60122", "level": level, "description": f"Test alert {n}"},
        "agent": {"id": agent_id},
        "id": f"1794886117.{n}",
    }
    return json.dumps(alert).encode() + b"\n"


@pytest.fixture
def conn(tmp_path):
    """A database holding alerts for agent 001 (two recent, one old) and agent 002."""
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_bytes(
        alert_line(1, "2026-11-17T09:00:00.000+0000", 5)
        + alert_line(2, "2026-11-17T11:30:00.000+0000", 12)
        + alert_line(3, "2026-11-16T11:00:00.000+0000", 9)  # 25 hours old
        + alert_line(4, "2026-11-17T11:00:00.000+0000", 7, agent_id="002")
    )
    conn = connect(tmp_path / "test.db")
    ingest_once(conn, alerts_file)
    return conn


def test_recent_alerts_are_24h_for_one_agent_newest_first(conn):
    alerts = recent_alerts(conn, "001", NOW)

    assert [a["id"] for a in alerts] == ["1794886117.2", "1794886117.1"]
    assert alerts[0]["level"] == 12
    assert alerts[0]["ruleId"] == "60122"
    assert alerts[0]["description"] == "Test alert 2"
    assert re.fullmatch(r"\d\d:\d\d", alerts[0]["time"])


def test_alert_counts_use_the_severity_mapping():
    alerts = [{"level": 3}, {"level": 6}, {"level": 7}, {"level": 12}, {"level": 15}]

    assert alert_counts(alerts) == {"low": 2, "medium": 1, "high": 2}
    assert alert_counts([]) == {"low": 0, "medium": 0, "high": 0}


def test_windows_device_matches_the_frontend_type(conn):
    device = windows_device(AGENT, 0, "AA:BB:CC:DD:EE:FF", recent_alerts(conn, "001", NOW), NOW)

    assert set(device) == DEVICE_KEYS | {"agentId"}
    assert device["id"] == "agent-001"
    assert device["name"] == "monitor1"
    assert device["os"] == "Microsoft Windows 11 Home"
    assert device["status"] == "online"
    assert device["source"] == "Wazuh agent"
    assert device["lastSeen"] == "Now"
    assert device["position"] == {"x": 22, "y": 25}
    assert device["alertCounts"] == {"low": 1, "medium": 0, "high": 1}
    assert device["mock"] is False


def test_disconnected_agent_is_offline_and_missing_mac_is_unknown():
    agent = Agent("002", "pc2", "192.168.1.18", "disconnected", "Windows", "", "")

    device = windows_device(agent, 1, "", [], NOW)

    assert device["status"] == "offline"
    assert device["mac"] == "Unknown"
    assert device["lastSeen"] == "Never"
    assert device["position"] == {"x": 78, "y": 25}


@pytest.mark.parametrize(
    "keep_alive, expected",
    [
        ("2026-11-17T11:59:30+00:00", "Now"),
        ("2026-11-17T11:45:00+00:00", "15 min ago"),
        ("2026-11-17T09:00:00+00:00", "3 h ago"),
        ("2026-11-15T12:00:00+00:00", "2 d ago"),
        ("", "Never"),
    ],
)
def test_last_seen(keep_alive, expected):
    assert last_seen(keep_alive, NOW) == expected


def test_android_devices_are_flagged_as_mock():
    devices = mock_android_devices()

    assert len(devices) == 2
    for device in devices:
        assert DEVICE_KEYS <= set(device)
        assert device["mock"] is True
        assert device["kind"] == "phone"
    assert devices[0]["alertCounts"] == {"low": 1, "medium": 2, "high": 0}


def test_get_mac_picks_the_adapter_holding_the_agent_ip():
    def fake_wazuh(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/user/authenticate":
            return httpx.Response(200, text="token")
        if request.url.path == "/syscollector/001/netaddr":
            items = [{"iface": "VMnet8", "address": "192.168.186.1"},
                     {"iface": "Wi-Fi", "address": "192.168.1.12"}]
        elif request.url.path == "/syscollector/001/netiface":
            items = [{"name": "VMnet8", "mac": "00:50:56:c0:00:08"},
                     {"name": "Wi-Fi", "mac": "94:bb:43:15:a4:5c"}]
        else:
            return httpx.Response(404)
        return httpx.Response(200, json={"data": {"affected_items": items}})

    client = WazuhClient("https://wazuh.test:55000", "user", "secret",
                         transport=httpx.MockTransport(fake_wazuh))

    assert client.get_mac(AGENT) == "94:BB:43:15:A4:5C"
    other = Agent("001", "x", "10.0.0.9", "active", "", "", "")
    assert client.get_mac(other) == ""  # no adapter has that IP
