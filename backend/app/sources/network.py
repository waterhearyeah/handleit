"""What every network-slot (DNS) adapter shares: device ids, the device list and the read cursor.

Every DNS tool gives the same kind of device: an address that uses it for
DNS, optionally with a name. So device ids are `dns-<address>` whichever tool
is plugged in, and reviews and explanations of a DNS device carry over when
the tool is swapped. Only one network tool is used at a time.
"""

import ipaddress
import sqlite3
from datetime import datetime, timedelta

from app.devices import ALERT_WINDOW, DNS_ID_PREFIX, last_seen, posture_severity_counts, split_dns
from app.sources.base import map_position

ID_PREFIX = DNS_ID_PREFIX
LABEL = "DNS filter only"  # Device.source for a device known only to DNS
ONLINE_WINDOW = timedelta(minutes=15)  # a device that asked nothing for this long shows as offline


def network_devices(conn: sqlite3.Connection, named: dict[str, str], groups: dict[str, list[str]],
                    now: datetime) -> list[dict]:
    """One device per named client (`groups`: name -> addresses), and per other address seen in 24 hours.

    `named` maps every address the tool has a name for to that name.
    """
    groups = {name: list(addresses) for name, addresses in groups.items()}
    rows = {r["address"]: r for r in conn.execute("SELECT * FROM dns_clients")}
    cutoff = (now - ALERT_WINDOW).isoformat()
    for address, row in rows.items():
        if row["last_seen"] >= cutoff:
            name = named.get(address) or row["name"] or address
            addresses = groups.setdefault(name, [])
            if address not in addresses:
                addresses.append(address)
    return [dns_device(name, addresses, rows, conn, index, now)
            for index, (name, addresses) in enumerate(groups.items())]


def dns_device(name: str, addresses: list[str], rows: dict, conn: sqlite3.Connection, index: int,
               now: datetime) -> dict:
    """Turn one DNS client (all its addresses) into a frontend `Device`.

    DNS does not say what kind of device it is or its OS, so `kind` is
    "unknown" and `os` and `mac` are None.
    """
    seen = [rows[a]["last_seen"] for a in addresses if a in rows]
    latest = max(seen) if seen else ""
    online = bool(latest) and now - datetime.fromisoformat(latest) <= ONLINE_WINDOW
    device_id = ID_PREFIX + addresses[0]
    events, hidden = split_dns(conn, device_id, addresses, now, since=now - ALERT_WINDOW)
    return {
        "id": device_id,
        "name": name,
        "kind": "unknown",
        "os": None,
        "ip": addresses[0],
        "mac": None,
        "status": "online" if online else "offline",
        "source": LABEL,
        "lastSeen": last_seen(latest, now),
        "position": map_position("network", index),
        "alerts": [],
        "alertCounts": posture_severity_counts(events),  # open DNS events in the last 24 hours
        "hiddenCount": hidden,
        "mock": False,
    }


def read_cursor(conn: sqlite3.Connection, key: str) -> str | None:
    """Where the last poll stopped reading this tool's query log, or None before the first poll."""
    row = conn.execute("SELECT value FROM dns_state WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def save_cursor(conn: sqlite3.Connection, key: str, value: str) -> None:
    """Remember where reading stopped; the caller commits it together with the new events."""
    conn.execute("INSERT OR REPLACE INTO dns_state (key, value) VALUES (?, ?)", (key, value))


def is_address(value: str) -> bool:
    """True for an IPv4 or IPv6 address (DNS tools also list MACs, names and subnets)."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
