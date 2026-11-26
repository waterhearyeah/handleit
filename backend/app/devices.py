"""Build the device list served by GET /api/devices, and each phone's posture.

Each device has the shape of the frontend's `Device` type (src/data/devices.ts).
- Windows devices: identity from the Wazuh Server API, alerts from SQLite.
- Android devices: identity from Headwind MDM, posture events from SQLite.
A field no source provides is None (null in JSON); the UI shows "—".
Alerts and posture events the user hid after review are left out of lists
and counts (see app/reviews.py); `hiddenCount` says how many.
"""

import json
import logging
import sqlite3
from datetime import datetime, timedelta, timezone

from app import headwind_client, wazuh_client
from app.config import settings
from app.db import connect
from app.headwind_client import HeadwindClient, HeadwindError
from app.posture import cap
from app.reviews import device_reviews, review_tag
from app.severity import severity_from_level
from app.wazuh_client import Agent, WazuhClient, WazuhError

log = logging.getLogger("handleit.devices")

ALERT_WINDOW = timedelta(hours=24)
SEVERITIES = ("low", "medium", "high")
MAX_ALERT_LIMIT = 1000
POSTURE_EVENT_LIMIT = 50
HEADWIND_ID_PREFIX = "hw-"
# No source knows where a device sits on the map: slots are given in list order.
WINDOWS_SLOTS = [(22, 25), (78, 25), (50, 14), (8, 50), (92, 50)]
PHONE_SLOTS = [(22, 76), (78, 76), (8, 88), (92, 88)]

_wazuh: WazuhClient | None = None  # clients are reused so their login tokens stay cached
_headwind: HeadwindClient | None = None
_mac_cache: dict[str, str] = {}  # agent id -> MAC; a MAC does not change


class DevicesUnavailable(RuntimeError):
    """Raised when neither Wazuh nor Headwind could be queried."""


def list_devices() -> list[dict]:
    """Return Windows devices, then Android devices.

    If one source is down its devices are left out and the reason is logged;
    only when both are down is DevicesUnavailable raised.
    """
    now = datetime.now(timezone.utc)
    conn = connect(settings.database_path)
    errors = []
    try:
        try:
            windows = windows_devices(conn, now)
        except WazuhError as exc:
            log.warning("Wazuh devices left out: %s", exc)
            windows, errors = [], errors + [f"Wazuh: {exc}"]
        try:
            phones = headwind_devices(conn, now)
        except HeadwindError as exc:
            log.warning("Headwind devices left out: %s", exc)
            phones, errors = [], errors + [f"Headwind: {exc}"]
    finally:
        conn.close()
    if len(errors) == 2:
        raise DevicesUnavailable(" / ".join(errors))
    return windows + phones


# ---- Windows (Wazuh) ----

def windows_devices(conn: sqlite3.Connection, now: datetime) -> list[dict]:
    """Return one device per Wazuh agent, with its last 24 hours of alerts."""
    global _wazuh
    if _wazuh is None:
        _wazuh = wazuh_client.client_from_settings()
    devices = []
    for slot, agent in enumerate(_wazuh.get_agents()):
        alerts, hidden = split_alerts(conn, agent.id, now)
        devices.append(windows_device(agent, slot, _mac_for(_wazuh, agent), alerts, now, hidden))
    return devices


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


def windows_device(agent: Agent, slot: int, mac: str, alerts: list[dict], now: datetime,
                   hidden: int = 0) -> dict:
    """Turn one Wazuh agent and its open alerts into a frontend `Device`."""
    x, y = WINDOWS_SLOTS[slot % len(WINDOWS_SLOTS)]
    return {
        "id": f"agent-{agent.id}",
        "name": agent.name,
        "kind": "laptop",  # Wazuh does not report the form factor
        "os": agent.os_name,
        "ip": agent.ip or None,
        "mac": mac or None,
        "status": "online" if agent.status == "active" else "offline",
        "source": "Wazuh agent",
        "agentId": agent.id,
        "lastSeen": last_seen(agent.last_keep_alive, now),
        "position": {"x": x, "y": y},
        "alerts": alerts,
        "alertCounts": alert_counts(alerts),
        "hiddenCount": hidden,
        "mock": False,
    }


def split_alerts(conn: sqlite3.Connection, agent_id: str, now: datetime) -> tuple[list[dict], int]:
    """Return an agent's open alerts from the last 24 hours, and how many are hidden.

    Open alerts come flagged first, then newest first, each with its review
    tag ("watching", "flagged", "back" or None).
    """
    reviews = device_reviews(conn, f"agent-{agent_id}", now)
    # Wazuh writes UTC timestamps in one fixed format, so text comparison orders them.
    cutoff = (now - ALERT_WINDOW).strftime("%Y-%m-%dT%H:%M:%S")
    rows = conn.execute(
        "SELECT wazuh_alert_id, timestamp, rule_id, rule_level, rule_description "
        "FROM alerts WHERE agent_id = ? AND timestamp >= ? ORDER BY timestamp DESC",
        (agent_id, cutoff),
    )
    alerts, hidden = [], 0
    for row in rows:
        tag = review_tag(reviews.get(f"wazuh:{agent_id}:{row['rule_id']}"), row["timestamp"])
        if tag == "hidden":
            hidden += 1
            continue
        alerts.append({
            "id": row["wazuh_alert_id"],
            "time": local_time(row["timestamp"]),
            "level": row["rule_level"],
            "ruleId": row["rule_id"],
            "description": row["rule_description"],
            "review": tag,
        })
    alerts.sort(key=lambda a: a["review"] != "flagged")  # stable: flagged first, newest first
    return alerts, hidden


def recent_alerts(conn: sqlite3.Connection, agent_id: str, now: datetime) -> list[dict]:
    """Return an agent's open alerts from the last 24 hours (see split_alerts)."""
    return split_alerts(conn, agent_id, now)[0]


def list_alerts(conn: sqlite3.Connection, device_id: str | None = None, severity: str | None = None,
                limit: int = 200, now: datetime | None = None) -> list[dict]:
    """Stored Wazuh alerts for GET /api/alerts, newest first.

    Each is a frontend `SecurityAlert` plus its `deviceId` and full `timestamp`.
    Hidden alerts are included, tagged "hidden". Raises ValueError for a bad filter.
    """
    now = now or datetime.now(timezone.utc)
    clauses, params = [], []
    if device_id:
        if not device_id.startswith("agent-"):
            raise ValueError("Only Windows devices (agent-...) have alerts; "
                             "phones have posture events at /api/devices/{id}/posture")
        clauses.append("agent_id = ?")
        params.append(device_id.removeprefix("agent-"))
    if severity:
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of: {', '.join(SEVERITIES)}")
        clauses.append("severity = ?")  # stored at ingest from rule.level
        params.append(severity)
    if not 1 <= limit <= MAX_ALERT_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_ALERT_LIMIT}")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        "SELECT wazuh_alert_id, agent_id, timestamp, rule_id, rule_level, rule_description "
        f"FROM alerts {where} ORDER BY timestamp DESC LIMIT ?",
        (*params, limit),
    )
    reviews: dict[str, dict] = {}  # agent id -> its reviews, looked up once
    alerts = []
    for row in rows:
        agent = row["agent_id"]
        if agent not in reviews:
            reviews[agent] = device_reviews(conn, f"agent-{agent}", now)
        alerts.append({
            "id": row["wazuh_alert_id"],
            "deviceId": f"agent-{agent}",
            "timestamp": row["timestamp"],
            "time": local_time(row["timestamp"]),
            "level": row["rule_level"],
            "ruleId": row["rule_id"],
            "description": row["rule_description"],
            "review": review_tag(reviews[agent].get(f"wazuh:{agent}:{row['rule_id']}"), row["timestamp"]),
        })
    return alerts


# ---- Android (Headwind) ----

def headwind_devices(conn: sqlite3.Connection, now: datetime) -> list[dict]:
    """Return one device per Headwind device, with posture event counts for 24 hours."""
    global _headwind
    if _headwind is None:
        _headwind = headwind_client.client_from_settings()
    phones = []
    for slot, device in enumerate(_headwind.search_devices()):
        number = device.get("number")
        if isinstance(number, str) and number:
            events, hidden = split_posture(conn, number, now, since=now - ALERT_WINDOW)
            phones.append(headwind_device(device, slot, posture_severity_counts(events), now, hidden))
    return phones


def headwind_device(device: dict, slot: int, counts: dict[str, int], now: datetime,
                    hidden: int = 0) -> dict:
    """Turn one Headwind device into a frontend `Device`.

    Headwind sends no LAN IP or MAC, so both are None. Its posture changes are
    served by /api/devices/{id}/posture, so `alerts` stays empty.
    """
    x, y = PHONE_SLOTS[slot % len(PHONE_SLOTS)]
    info = device.get("info") if isinstance(device.get("info"), dict) else {}
    android = cap(device.get("androidVersion") or info.get("androidVersion"))
    last_update = millis_to_datetime(device.get("lastUpdate"))
    online = last_update is not None and (
        now - last_update <= timedelta(minutes=settings.headwind_offline_minutes)
    )
    return {
        "id": HEADWIND_ID_PREFIX + device["number"],
        "name": cap(device.get("description")) or device["number"],
        "kind": "phone",
        "os": f"Android {android}" if android else None,
        "ip": None,
        "mac": None,
        "status": "online" if online else "offline",
        "source": "Headwind MDM",
        "lastSeen": last_seen(last_update.isoformat() if last_update else "", now),
        "position": {"x": x, "y": y},
        "alerts": [],
        "alertCounts": counts,
        "hiddenCount": hidden,
        "mock": False,
    }


def split_posture(conn: sqlite3.Connection, number: str, now: datetime,
                  since: datetime | None = None) -> tuple[list[dict], int]:
    """Return a phone's open posture events (flagged first, then newest), and how many are hidden."""
    reviews = device_reviews(conn, HEADWIND_ID_PREFIX + number, now)
    rows = conn.execute(
        "SELECT id, event_type, rule_id, level, severity, timestamp, summary FROM posture_events "
        "WHERE device_number = ? AND timestamp >= ? ORDER BY id DESC",
        (number, since.isoformat() if since else ""),
    )
    events, hidden = [], 0
    for e in rows:
        tag = review_tag(reviews.get(f"headwind:{number}:{e['id']}"), e["timestamp"])
        if tag == "hidden":
            hidden += 1
            continue
        events.append({
            "id": e["id"],
            "time": local_time(e["timestamp"]),
            "timestamp": e["timestamp"],
            "eventType": e["event_type"],
            "ruleId": e["rule_id"],
            "level": e["level"],
            "severity": e["severity"],
            "summary": e["summary"],
            "review": tag,
        })
    events.sort(key=lambda e: e["review"] != "flagged")  # stable: flagged first, newest first
    return events, hidden


def posture_severity_counts(events: list[dict]) -> dict[str, int]:
    """Count posture events per severity."""
    counts = {"low": 0, "medium": 0, "high": 0}
    for event in events:
        counts[event["severity"]] += 1
    return counts


def posture_counts(conn: sqlite3.Connection, number: str, now: datetime) -> dict[str, int]:
    """Count a device's open posture events in the last 24 hours, per severity."""
    return posture_severity_counts(split_posture(conn, number, now, since=now - ALERT_WINDOW)[0])


def device_posture(device_id: str, now: datetime | None = None) -> dict | None:
    """Return a phone's current posture and recent posture events, or None if unknown.

    Read from SQLite only (the poller's last snapshot), so it never calls Headwind.
    """
    if not device_id.startswith(HEADWIND_ID_PREFIX):
        return None
    number = device_id.removeprefix(HEADWIND_ID_PREFIX)
    conn = connect(settings.database_path)
    try:
        row = conn.execute(
            "SELECT taken_at, snapshot_json FROM headwind_snapshots WHERE device_number = ?",
            (number,),
        ).fetchone()
        if row is None:
            return None
        snap = json.loads(row["snapshot_json"])
        events, hidden = split_posture(conn, number, now or datetime.now(timezone.utc))
    finally:
        conn.close()
    return {
        "current": {
            "androidVersion": snap.get("android_version"),
            "patchLevel": None,  # Headwind does not report the security patch level
            "appCount": len(snap["apps"]) if snap.get("apps") is not None else None,
            "lastSync": snap.get("last_update"),
            "polledAt": row["taken_at"],
        },
        "events": events[:POSTURE_EVENT_LIMIT],
        "hiddenCount": hidden,
    }


# ---- Shared ----

def alert_counts(alerts: list[dict]) -> dict[str, int]:
    """Count alerts per severity; severity comes only from the Wazuh rule level."""
    counts = {"low": 0, "medium": 0, "high": 0}
    for alert in alerts:
        counts[severity_from_level(alert["level"])] += 1
    return counts


def millis_to_datetime(millis) -> datetime | None:
    """Turn Headwind's epoch milliseconds into a UTC datetime, or None."""
    if not isinstance(millis, (int, float)) or millis <= 0:
        return None
    return datetime.fromtimestamp(millis / 1000, timezone.utc)


def local_time(timestamp: str) -> str:
    """Show an ISO timestamp as HH:mm in the server's local time."""
    return datetime.fromisoformat(timestamp).astimezone().strftime("%H:%M")


def last_seen(last_keep_alive: str, now: datetime) -> str:
    """Describe how long ago a device last reported, e.g. 'Now' or '5 min ago'."""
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
