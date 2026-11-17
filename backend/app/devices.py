"""Build the device list served by GET /api/devices.

Each device has the shape of the frontend's `Device` type (src/data/devices.ts).
Windows devices are live: identity from the Wazuh Server API, alerts from
SQLite. Android devices are mock data and flagged `mock: true`.
"""

import copy
import sqlite3
from datetime import datetime, timedelta, timezone

from app.config import settings
from app.db import connect
from app.mock_devices import MOCK_ANDROID_DEVICES
from app.severity import severity_from_level
from app.wazuh_client import Agent, WazuhClient, WazuhError, client_from_settings

ALERT_WINDOW = timedelta(hours=24)
# Wazuh has no idea where a device sits on the map: slots are given in agent order.
WINDOWS_SLOTS = [(22, 25), (78, 25), (50, 14), (8, 50), (92, 50)]

_client: WazuhClient | None = None  # reused so its login token stays cached
_mac_cache: dict[str, str] = {}  # agent id -> MAC; a MAC does not change


def list_devices() -> list[dict]:
    """Return every device: live Windows agents first, then mock Android devices."""
    global _client
    if _client is None:
        _client = client_from_settings()
    agents = _client.get_agents()
    conn = connect(settings.database_path)
    try:
        now = datetime.now(timezone.utc)
        windows = [
            windows_device(agent, slot, _mac_for(_client, agent), recent_alerts(conn, agent.id, now), now)
            for slot, agent in enumerate(agents)
        ]
    finally:
        conn.close()
    return windows + mock_android_devices()


def _mac_for(client: WazuhClient, agent: Agent) -> str:
    """Look up an agent's MAC once and remember it; '' if the inventory lacks it."""
    if agent.id not in _mac_cache:
        try:
            mac = client.get_mac(agent)
        except WazuhError:
            return ""  # inventory unavailable: the device still shows, without a MAC
        if not mac:
            return ""
        _mac_cache[agent.id] = mac
    return _mac_cache[agent.id]


def windows_device(agent: Agent, slot: int, mac: str, alerts: list[dict], now: datetime) -> dict:
    """Turn one Wazuh agent and its alerts into a frontend `Device`."""
    x, y = WINDOWS_SLOTS[slot % len(WINDOWS_SLOTS)]
    return {
        "id": f"agent-{agent.id}",
        "name": agent.name,
        "kind": "laptop",  # Wazuh does not report the form factor
        "os": agent.os_name,
        "ip": agent.ip,
        "mac": mac or "Unknown",
        "status": "online" if agent.status == "active" else "offline",
        "source": "Wazuh agent",
        "agentId": agent.id,
        "lastSeen": last_seen(agent.last_keep_alive, now),
        "position": {"x": x, "y": y},
        "alerts": alerts,
        "alertCounts": alert_counts(alerts),
        "mock": False,
    }


def mock_android_devices() -> list[dict]:
    """Return the mock Android devices with their alert counts filled in."""
    devices = copy.deepcopy(MOCK_ANDROID_DEVICES)
    for device in devices:
        device["alertCounts"] = alert_counts(device["alerts"])
    return devices


def recent_alerts(conn: sqlite3.Connection, agent_id: str, now: datetime) -> list[dict]:
    """Return an agent's alerts from the last 24 hours, newest first."""
    # Wazuh writes UTC timestamps in one fixed format, so text comparison orders them.
    cutoff = (now - ALERT_WINDOW).strftime("%Y-%m-%dT%H:%M:%S")
    rows = conn.execute(
        "SELECT wazuh_alert_id, timestamp, rule_id, rule_level, rule_description "
        "FROM alerts WHERE agent_id = ? AND timestamp >= ? ORDER BY timestamp DESC",
        (agent_id, cutoff),
    )
    return [
        {
            "id": row["wazuh_alert_id"],
            "time": datetime.fromisoformat(row["timestamp"]).astimezone().strftime("%H:%M"),
            "level": row["rule_level"],
            "ruleId": row["rule_id"],
            "description": row["rule_description"],
        }
        for row in rows
    ]


def alert_counts(alerts: list[dict]) -> dict[str, int]:
    """Count alerts per severity; severity comes only from the Wazuh rule level."""
    counts = {"low": 0, "medium": 0, "high": 0}
    for alert in alerts:
        counts[severity_from_level(alert["level"])] += 1
    return counts


def last_seen(last_keep_alive: str, now: datetime) -> str:
    """Describe how long ago the agent last reported, e.g. 'Now' or '5 min ago'."""
    if not last_keep_alive:
        return "Never"
    minutes = int((now - datetime.fromisoformat(last_keep_alive)).total_seconds() // 60)
    if minutes < 2:
        return "Now"
    if minutes < 60:
        return f"{minutes} min ago"
    if minutes < 24 * 60:
        return f"{minutes // 60} h ago"
    return f"{minutes // (24 * 60)} d ago"
