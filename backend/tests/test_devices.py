"""Tests for the /api/devices builders. No Wazuh and no real database needed."""

import json
import re
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import devices as devices_module
from app.db import connect
from app.devices import (
    DevicesUnavailable,
    alert_counts,
    device_posture,
    last_seen,
    list_devices,
    posture_counts,
    recent_alerts,
)
from app.headwind_client import HeadwindError
from app.headwind_poller import poll_once
from app.ingester import ingest_once
from app.sources import registry
from app.sources.headwind import HeadwindSource, headwind_device
from app.sources.wazuh import WazuhSource, windows_device
from app.wazuh_client import Agent, WazuhClient, WazuhError

NOW = datetime(2026, 11, 17, 12, 0, 0, tzinfo=timezone.utc)
AGENT = Agent("001", "monitor1", "192.168.1.12", "active", "Microsoft Windows 11 Home",
              "10.0.26200", "2026-11-17T11:59:30+00:00")
# Every field of the frontend `Device` type, plus the two phase 3 additions.
DEVICE_KEYS = {"id", "name", "kind", "os", "ip", "mac", "status", "source", "lastSeen",
               "position", "alerts", "alertCounts", "hiddenCount", "mock"}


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


def test_disconnected_agent_is_offline_and_missing_mac_is_null():
    agent = Agent("002", "pc2", "192.168.1.18", "disconnected", "Windows", "", "")

    device = windows_device(agent, 1, "", [], NOW)

    assert device["status"] == "offline"
    assert device["mac"] is None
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


def headwind_raw(number="realphone", description="samsung galaxy", minutes_ago=1, android="11"):
    """One device as HeadwindClient.search_devices() returns it."""
    last = NOW - timedelta(minutes=minutes_ago)
    return {"number": number, "description": description, "androidVersion": android,
            "lastUpdate": int(last.timestamp() * 1000),
            "info": {"applications": [{"pkg": "com.android.chrome", "version": "158"}]}}


def test_headwind_device_matches_the_frontend_type_with_nulls_for_gaps():
    counts = {"low": 1, "medium": 0, "high": 0}

    device = headwind_device(headwind_raw(), 0, counts, NOW)

    assert set(device) == DEVICE_KEYS
    assert device["id"] == "hw-realphone"
    assert device["name"] == "samsung galaxy"
    assert device["kind"] == "phone"
    assert device["os"] == "Android 11"
    assert device["ip"] is None and device["mac"] is None  # Headwind does not send them
    assert device["status"] == "online"
    assert device["source"] == "Headwind MDM"
    assert device["lastSeen"] == "Now"
    assert device["position"] == {"x": 22, "y": 76}
    assert device["alerts"] == []
    assert device["alertCounts"] == counts
    assert device["mock"] is False


def test_headwind_device_offline_and_unnamed():
    device = headwind_device(headwind_raw(description="", minutes_ago=60 * 30), 1, {}, NOW)

    assert device["status"] == "offline"
    assert device["name"] == "realphone"  # falls back to the device number
    assert device["lastSeen"] == "1 d ago"


class FakeHeadwind:
    def __init__(self, devices):
        self.devices = devices

    def search_devices(self):
        if isinstance(self.devices, Exception):
            raise self.devices
        return self.devices


class DownWazuh:
    """A Wazuh API that cannot be reached."""

    def __init__(self, message: str) -> None:
        self.message = message

    def get_agents(self):
        raise WazuhError(self.message)


def use_sources(monkeypatch, *sources) -> None:
    """Make list_devices() use these adapters instead of the ones from .env."""
    monkeypatch.setattr(registry, "_active", list(sources))


@pytest.fixture
def posture_db(tmp_path, monkeypatch):
    """A database where realphone has a baseline and then gained one app."""
    db = tmp_path / "posture.db"
    monkeypatch.setattr(devices_module.settings, "database_path", str(db))
    conn = connect(db)
    poll_once(conn, FakeHeadwind([headwind_raw()]), NOW, 15)
    changed = headwind_raw()
    changed["info"]["applications"].append({"pkg": "com.new.app", "version": "1"})
    poll_once(conn, FakeHeadwind([changed]), NOW, 15)
    return conn


def test_posture_counts_cover_24_hours(posture_db):
    assert posture_counts(posture_db, "realphone", NOW) == {"low": 1, "medium": 0, "high": 0}
    later = NOW + timedelta(hours=25)
    assert posture_counts(posture_db, "realphone", later) == {"low": 0, "medium": 0, "high": 0}


def test_device_posture_returns_current_state_and_events(posture_db):
    result = device_posture("hw-realphone")

    assert result["current"]["androidVersion"] == "11"
    assert result["current"]["patchLevel"] is None
    assert result["current"]["appCount"] == 2
    assert result["current"]["lastSync"].startswith("2026-11-17T11:59")
    [event] = result["events"]
    assert event["eventType"] == "app_installed"
    assert event["summary"] == "New app installed: com.new.app"
    assert event["severity"] == "low" and event["ruleId"] == "100101"


@pytest.mark.parametrize("device_id", ["hw-unknown", "agent-001"])
def test_device_posture_is_none_for_other_devices(posture_db, device_id):
    assert device_posture(device_id) is None


def test_list_shows_phones_when_wazuh_is_down(posture_db, monkeypatch):
    use_sources(monkeypatch, WazuhSource(client=DownWazuh("down")),
                HeadwindSource(client=FakeHeadwind([headwind_raw()])))

    ids = [d["id"] for d in list_devices()]

    assert ids == ["hw-realphone"]


def test_list_fails_only_when_both_sources_are_down(posture_db, monkeypatch):
    use_sources(monkeypatch, WazuhSource(client=DownWazuh("wazuh down")),
                HeadwindSource(client=FakeHeadwind(HeadwindError("headwind down"))))

    with pytest.raises(DevicesUnavailable, match="Wazuh: wazuh down / Headwind: headwind down"):
        list_devices()


def test_list_is_empty_when_no_source_is_chosen(posture_db, monkeypatch):
    use_sources(monkeypatch)

    assert list_devices() == []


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


def test_get_tailscale_ip_picks_the_100_64_address_from_the_inventory():
    def fake_wazuh(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/user/authenticate":
            return httpx.Response(200, text="token")
        items = [{"iface": "Ethernet0", "address": "192.168.186.136"},
                 {"iface": "Ethernet0", "address": "fe80::1"},
                 {"iface": "Tailscale", "address": "100.93.37.31"}]
        return httpx.Response(200, json={"data": {"affected_items": items}})

    client = WazuhClient("https://wazuh.test:55000", "user", "secret", transport=httpx.MockTransport(fake_wazuh))

    assert client.get_tailscale_ip(AGENT) == "100.93.37.31"


def test_a_windows_device_shows_its_tailscale_address_when_it_has_one():
    from app.sources.wazuh import windows_device

    agent = Agent("001", "monitor1", "192.168.186.136", "active", "Windows 11", "10", "")
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)

    assert windows_device(agent, 0, "", [], now, ip="100.93.37.31")["ip"] == "100.93.37.31"
    assert windows_device(agent, 0, "", [], now)["ip"] == "192.168.186.136"  # no Tailscale: Wazuh's address


def test_dns_twin_supplies_the_tailscale_address_when_the_inventory_has_none():
    from app.devices import attach_network

    counts = {"low": 0, "medium": 0, "high": 0}
    laptop = {"ip": "192.168.186.136", "alertCounts": dict(counts), "hiddenCount": 0}
    tailscale_laptop = {"ip": "100.70.252.96", "alertCounts": dict(counts), "hiddenCount": 0}
    phone = {"ip": None, "alertCounts": dict(counts), "hiddenCount": 0}
    dns = {"id": "dns-100.93.37.31", "ip": "100.93.37.31", "alertCounts": dict(counts), "hiddenCount": 0}

    for device in (laptop, tailscale_laptop, phone):
        attach_network(device, dns)

    assert laptop["ip"] == "100.93.37.31"  # stale inventory: the DNS server's Tailscale view wins
    assert tailscale_laptop["ip"] == "100.70.252.96"  # already a Tailscale address: kept
    assert phone["ip"] is None  # Headwind reports no IP; left as is
