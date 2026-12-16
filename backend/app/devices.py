"""The device list served by GET /api/devices, and the slot tables behind it.

Devices come from the active sources (app/sources): each adapter turns its
tool's devices into the frontend's `Device` shape (src/data/devices.ts).
This module merges them, and holds the helpers that read the slot tables:
`alerts` for the host slot and `posture_events` for the mobile slot.

A field no source provides is None (null in JSON); the UI shows "—".
Alerts and posture events the user hid after review are left out of lists
and counts (see app/reviews.py); `hiddenCount` says how many.
"""

import json
import logging
import sqlite3
from datetime import datetime, timedelta, timezone

from app.config import settings
from app.db import connect
from app.alert_groups import group_title, is_package_group, package_summary
from app.reviews import device_reviews, review_tag
from app.severity import severity_from_level
from app.tailscale import is_tailscale

log = logging.getLogger("handleit.devices")

ALERT_WINDOW = timedelta(hours=24)
SEVERITIES = ("low", "medium", "high")
MAX_ALERT_LIMIT = 1000
# Time ranges for a device's alert list (GET /api/devices/{id}/alerts); each one includes the shorter ones.
ALERT_RANGES = {"24h": timedelta(hours=24), "3d": timedelta(days=3), "7d": timedelta(days=7), "30d": timedelta(days=30)}
DEVICE_ALERT_LIMIT = 200  # lines sent at most; the counts still cover the whole range
POSTURE_EVENT_LIMIT = 50
HEADWIND_ID_PREFIX = "hw-"  # mobile-slot device ids (used by the posture route)


class DevicesUnavailable(RuntimeError):
    """Raised when every active source failed."""


def list_devices(now: datetime | None = None) -> list[dict]:
    """Return the devices of every active source, in slot order (host, mobile, network).

    If a source is down its devices are left out and the reason is logged;
    only when all of them are down is DevicesUnavailable raised.

    A network (DNS) device with the same name as a host or mobile device is
    the same device: it is not listed twice; instead that device gets its DNS
    events counted and `networkId` pointing at them. Devices seen only by DNS
    have `networkId` set to their own id; devices without DNS data, None.
    """
    # Imported here: the adapters themselves import the helpers in this module.
    from app.sources.base import SourceUnavailable
    from app.sources.registry import active_sources

    now = now or datetime.now(timezone.utc)  # tests pass a fixed time
    sources = active_sources()
    devices, errors = [], []
    by_name: dict[str, dict] = {}  # devices that have their own agent or MDM, by name
    conn = connect(settings.database_path)
    try:
        for source in sources:
            try:
                found = source.devices(conn, now)
            except SourceUnavailable as exc:
                log.warning("%s devices left out: %s", source.title, exc)
                errors.append(f"{source.title}: {exc}")
                continue
            for device in found:
                device.setdefault("networkId", None)
                if source.slot != "network":
                    by_name[device["name"].casefold()] = device
                elif (twin := by_name.get(device["name"].casefold())) is not None:
                    attach_network(twin, device)
                    continue
                else:
                    device["networkId"] = device["id"]
                devices.append(device)
    finally:
        conn.close()
    if sources and len(errors) == len(sources):
        raise DevicesUnavailable(" / ".join(errors))
    return devices


def attach_network(device: dict, dns_device: dict) -> None:
    """Show a DNS device's events on the host or mobile device with the same name.

    If the device shows an address that is not a Tailscale one (an agent whose
    inventory predates Tailscale, say) and the DNS server sees it at a Tailscale
    address, that address is shown instead. Phones keep `ip: null`: Headwind
    does not report one.
    """
    device["networkId"] = dns_device["id"]
    if device.get("ip") and not is_tailscale(device["ip"]) and is_tailscale(dns_device.get("ip")):
        device["ip"] = dns_device["ip"]
    for severity, count in dns_device["alertCounts"].items():
        device["alertCounts"][severity] += count
    device["hiddenCount"] += dns_device["hiddenCount"]


# ---- Host slot table: alerts ----

def split_alerts(conn: sqlite3.Connection, agent_id: str, now: datetime,
                 window: timedelta = ALERT_WINDOW) -> tuple[list[dict], int]:
    """Return an agent's open alert lines from the last `window` (24 hours), and how many are hidden.

    A line is one alert, except that a vulnerable package's alerts make one
    line together (app/alert_groups.py): "pillow 12.2.0: 55 known
    vulnerabilities", at the level of its worst CVE. Open lines come flagged
    first, then newest first, each with its review tag ("watching", "flagged",
    "back" or None).
    """
    reviews = device_reviews(conn, f"agent-{agent_id}", now)
    # Wazuh writes UTC timestamps in one fixed format, so text comparison orders them.
    cutoff = (now - window).strftime("%Y-%m-%dT%H:%M:%S")
    rows = conn.execute(
        "SELECT wazuh_alert_id, timestamp, rule_id, rule_level, rule_description, group_key "
        "FROM alerts WHERE agent_id = ? AND timestamp >= ? ORDER BY timestamp DESC",
        (agent_id, cutoff),
    )
    lines, packages = [], {}  # packages: group key -> its line
    for row in rows:
        key = row["group_key"]
        if key in packages:  # one more alert of a package that already has its line
            line = packages[key]
            line["group"]["alerts"] += 1
            if row["rule_level"] > line["level"]:
                line.update(level=row["rule_level"], ruleId=row["rule_id"])
            continue
        line = {
            "id": row["wazuh_alert_id"],  # the newest alert: Explain covers its whole group
            "time": local_time(row["timestamp"]),
            "timestamp": datetime.fromisoformat(row["timestamp"]).isoformat(),  # standard ISO for the browser
            "level": row["rule_level"],
            "ruleId": row["rule_id"],
            "description": row["rule_description"],
            "review": review_tag(reviews.get(key), row["timestamp"]),
            "group": None,
        }
        if is_package_group(key):
            summary = package_summary(conn, key)
            line.update(description=group_title(summary), group={
                "package": summary["package"], "version": summary["version"],
                "vulnerabilities": summary["total"], "alerts": 1})
            packages[key] = line
        lines.append(line)
    hidden = sum(line["review"] == "hidden" for line in lines)
    lines = [line for line in lines if line["review"] != "hidden"]
    lines.sort(key=lambda a: a["review"] != "flagged")  # stable: flagged first, newest first
    return lines, hidden


def recent_alerts(conn: sqlite3.Connection, agent_id: str, now: datetime) -> list[dict]:
    """Return an agent's open alerts from the last 24 hours (see split_alerts)."""
    return split_alerts(conn, agent_id, now)[0]


def device_alerts(conn: sqlite3.Connection, device_id: str, range_: str = "24h",
                  severities: tuple[str, ...] = SEVERITIES, now: datetime | None = None) -> dict:
    """A Windows device's open alert lines for its page: one time range, chosen severities.

    `counts` covers every severity in the range, so the page can show how many
    low alerts the filter leaves out; `alerts` holds at most DEVICE_ALERT_LIMIT
    lines of the chosen severities (flagged first, then high to low, then newest). Raises ValueError
    for a bad device, range or severity.
    """
    now = now or datetime.now(timezone.utc)
    if not device_id.startswith("agent-"):
        raise ValueError("Only Windows devices (agent-...) have alerts")
    check_filter(range_, severities)
    lines, hidden = split_alerts(conn, device_id.removeprefix("agent-"), now, ALERT_RANGES[range_])
    counts, chosen = filter_lines(lines, severities)
    return {"range": range_, "counts": counts, "hidden": hidden, "total": len(chosen),
            "alerts": chosen[:DEVICE_ALERT_LIMIT]}


def check_filter(range_: str, severities: tuple[str, ...]) -> None:
    """Raise ValueError for an unknown time range or severity."""
    if range_ not in ALERT_RANGES:
        raise ValueError(f"range must be one of: {', '.join(ALERT_RANGES)}")
    if bad := [s for s in severities if s not in SEVERITIES]:
        raise ValueError(f"severity must be among: {', '.join(SEVERITIES)} (got {', '.join(bad)})")


def filter_lines(lines: list[dict], severities: tuple[str, ...]) -> tuple[dict[str, int], list[dict]]:
    """Count lines per severity, and keep those of the chosen severities in page order.

    Order: flagged first, then the most severe, then newest (lines arrive newest first),
    so a few high items never sink below many medium ones. Severity comes from the
    rule level only.
    """
    rank = {"high": 0, "medium": 1, "low": 2}
    chosen = [line for line in lines if severity_from_level(line["level"]) in severities]
    chosen.sort(key=lambda line: (line["review"] != "flagged", rank[severity_from_level(line["level"])]))
    return alert_counts(lines), chosen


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
        "SELECT wazuh_alert_id, agent_id, timestamp, rule_id, rule_level, rule_description, group_key "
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
            "review": review_tag(reviews[agent].get(row["group_key"]), row["timestamp"]),
        })
    return alerts


# ---- Mobile slot table: posture_events ----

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


# ---- Network slot table: dns_events ----

DNS_ID_PREFIX = "dns-"  # network-slot device ids: "dns-" + the device's first address


def dns_addresses(conn: sqlite3.Connection, dns_id: str) -> tuple[str | None, list[str]]:
    """A DNS device's name and all its addresses: those the DNS server has under the same name."""
    address = dns_id.removeprefix(DNS_ID_PREFIX)
    row = conn.execute("SELECT name FROM dns_clients WHERE address = ?", (address,)).fetchone()
    if row is None or not row["name"]:
        return None, [address]
    others = [r["address"] for r in conn.execute(
        "SELECT address FROM dns_clients WHERE name = ? COLLATE NOCASE AND address != ?", (row["name"], address))]
    return row["name"], [address, *others]


def split_dns(conn: sqlite3.Connection, dns_id: str, addresses: list[str], now: datetime,
              since: datetime | None = None) -> tuple[list[dict], int]:
    """Return a DNS device's open events (flagged first, then newest), and how many are hidden."""
    reviews = device_reviews(conn, dns_id, now)
    marks = ",".join("?" * len(addresses))
    rows = conn.execute(
        "SELECT id, client_address, event_type, rule_id, level, severity, timestamp, domain, summary, details_json "
        f"FROM dns_events WHERE client_address IN ({marks}) AND timestamp >= ? ORDER BY timestamp DESC, id DESC",
        (*addresses, since.isoformat() if since else ""),
    )
    events, hidden = [], 0
    for e in rows:
        tag = review_tag(reviews.get(f"dns:{e['client_address']}:{e['id']}"), e["timestamp"])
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
            "summary": e["summary"],  # fixed template, but may contain a domain name: untrusted text
            "count": json.loads(e["details_json"]).get("count", 1),
            "review": tag,
        })
    events.sort(key=lambda e: e["review"] != "flagged")  # stable: flagged first, newest first
    return events, hidden


def device_network(dns_id: str, now: datetime | None = None, range_: str | None = None,
                   severities: tuple[str, ...] = SEVERITIES) -> dict | None:
    """A device's DNS activity: its addresses, when it was seen, and its open DNS events.

    `range_` (a key of ALERT_RANGES; None for all stored events) and `severities` filter
    the events as on the alert list: `counts` covers every severity in the range,
    `events` the chosen ones (flagged first, then high to low, then newest).
    None if the id is not a DNS device id; ValueError for a bad filter.
    Read from SQLite only, so it never calls the DNS server.
    """
    if not dns_id.startswith(DNS_ID_PREFIX):
        return None
    if range_ is not None:
        check_filter(range_, severities)
    now = now or datetime.now(timezone.utc)
    since = now - ALERT_RANGES[range_] if range_ else None
    conn = connect(settings.database_path)
    try:
        name, addresses = dns_addresses(conn, dns_id)
        marks = ",".join("?" * len(addresses))
        first, last = conn.execute(
            f"SELECT MIN(first_seen), MAX(last_seen) FROM dns_clients WHERE address IN ({marks})", addresses
        ).fetchone()
        events, hidden = split_dns(conn, dns_id, addresses, now, since)
    finally:
        conn.close()
    counts, chosen = filter_lines(events, severities)
    return {
        "name": name,
        "addresses": addresses,
        "firstSeen": first,
        "lastSeen": last,
        "range": range_,
        "counts": counts,
        "total": len(chosen),
        "events": chosen[:DEVICE_ALERT_LIMIT],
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
