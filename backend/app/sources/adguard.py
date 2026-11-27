"""AdGuard Home adapter for the network slot (DNS).

Devices are the clients AdGuard knows: its named clients, plus any other
address that asked something in the last 24 hours. Events come from the query
log (app/dns.py): blocked dangerous or risky sites, attempts to get around DNS
filtering, new devices and many failed lookups. Severity comes from the fixed
table in app/dns.py. Only events are stored, never the full query log.
"""

import ipaddress
import sqlite3
from datetime import datetime, timedelta

from app import adguard_client
from app.adguard_client import AdGuardClient, AdGuardError
from app.config import settings
from app.devices import ALERT_WINDOW, last_seen
from app.dns import process, time_key
from app.posture import cap
from app.sources.base import SourceUnavailable, map_position

ONLINE_WINDOW = timedelta(minutes=15)  # a device that asked nothing for this long shows as offline
PAGE_SIZE = 500
MAX_PAGES = 20  # at most 10,000 queries per poll
CURSOR_KEY = "adguard_querylog_cursor"


class AdGuardSource:
    """Every device that uses AdGuard Home for DNS."""

    name = "adguard"
    slot = "network"
    title = "AdGuard"
    label = "DNS filter only"
    id_prefix = "dns-"

    def __init__(self, client: AdGuardClient | None = None) -> None:
        """Tests pass a client; normally it comes from backend/.env."""
        self._client = client
        self.poll_seconds = settings.adguard_poll_seconds

    def _api(self) -> AdGuardClient:
        if self._client is None:
            try:
                self._client = adguard_client.client_from_settings()
            except AdGuardError as exc:
                raise SourceUnavailable(str(exc)) from exc
        return self._client

    def devices(self, conn: sqlite3.Connection, now: datetime) -> list[dict]:
        """One device per named AdGuard client, and per other address seen in the last 24 hours."""
        try:
            named, groups = known_clients(self._api().clients())
        except AdGuardError as exc:
            raise SourceUnavailable(str(exc)) from exc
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

    def collect(self, conn: sqlite3.Connection, now: datetime) -> int:
        """Read the query log back to where the last poll stopped, and store new events."""
        row = conn.execute("SELECT value FROM dns_state WHERE key = ?", (CURSOR_KEY,)).fetchone()
        cursor = row["value"] if row else None
        try:
            api = self._api()
            list_names = {f["id"]: f.get("name") or "" for f in api.filter_lists().get("filters") or []}
            named, _ = known_clients(api.clients())
            entries = _new_entries(api, cursor)
        except AdGuardError as exc:
            raise SourceUnavailable(str(exc)) from exc
        if not entries:
            return 0
        entries.sort(key=lambda e: time_key(e["time"]))
        with conn:  # events and where reading stopped are saved together, so a restart never repeats them
            count = process(conn, entries, list_names, named, baseline=cursor is None)
            conn.execute("INSERT OR REPLACE INTO dns_state (key, value) VALUES (?, ?)",
                         (CURSOR_KEY, time_key(entries[-1]["time"])))
        return count


def _new_entries(api: AdGuardClient, cursor: str | None) -> list[dict]:
    """Query log entries newer than the cursor; on the first run, just the newest page (the baseline)."""
    entries, older_than = [], None
    for _ in range(MAX_PAGES):
        body = api.query_log(limit=PAGE_SIZE, older_than=older_than)
        page = body.get("data") or []
        fresh = [e for e in page if e.get("time") and (cursor is None or time_key(e["time"]) > cursor)]
        entries += fresh
        if cursor is None or not page or len(fresh) < len(page) or not body.get("oldest"):
            break
        older_than = body["oldest"]
    return entries


def known_clients(body: dict) -> tuple[dict[str, str], dict[str, list[str]]]:
    """From AdGuard's client list: every address it has a name for, and the named clients' addresses.

    Named (persistent) clients win over names AdGuard found itself.
    """
    named: dict[str, str] = {}
    groups: dict[str, list[str]] = {}
    for client in body.get("clients") or []:
        name = cap(client.get("name"))
        addresses = [i for i in client.get("ids") or [] if _is_address(i)]
        if name and addresses:
            groups[name] = addresses
            for address in addresses:
                named[address] = name
    for client in body.get("auto_clients") or []:
        if _is_address(client.get("ip") or "") and client.get("name"):
            named.setdefault(client["ip"], cap(client["name"]))
    return named, groups


def dns_device(name: str, addresses: list[str], rows: dict, conn: sqlite3.Connection, index: int,
               now: datetime) -> dict:
    """Turn one DNS client (all its addresses) into a frontend `Device`.

    DNS does not say what kind of device it is or its OS, so `kind` is
    "unknown" and `os` and `mac` are None.
    """
    seen = [rows[a]["last_seen"] for a in addresses if a in rows]
    latest = max(seen) if seen else ""
    online = bool(latest) and now - datetime.fromisoformat(latest) <= ONLINE_WINDOW
    return {
        "id": AdGuardSource.id_prefix + addresses[0],
        "name": name,
        "kind": "unknown",
        "os": None,
        "ip": addresses[0],
        "mac": None,
        "status": "online" if online else "offline",
        "source": AdGuardSource.label,
        "lastSeen": last_seen(latest, now),
        "position": map_position(AdGuardSource.slot, index),
        "alerts": [],
        "alertCounts": dns_counts(conn, addresses, now),
        "hiddenCount": 0,
        "mock": False,
    }


def dns_counts(conn: sqlite3.Connection, addresses: list[str], now: datetime) -> dict[str, int]:
    """A device's DNS events in the last 24 hours, per severity."""
    counts = {"low": 0, "medium": 0, "high": 0}
    marks = ",".join("?" * len(addresses))
    rows = conn.execute(
        f"SELECT severity, COUNT(*) AS n FROM dns_events WHERE client_address IN ({marks}) "
        "AND timestamp >= ? GROUP BY severity",
        (*addresses, (now - ALERT_WINDOW).isoformat()),
    )
    for row in rows:
        counts[row["severity"]] = row["n"]
    return counts


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
