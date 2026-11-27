"""AdGuard Home adapter for the network slot (DNS).

Devices are the clients AdGuard knows: its named clients, plus any other
address that asked something in the last 24 hours. Events come from the query
log (app/dns.py): blocked dangerous or risky sites, attempts to get around DNS
filtering, new devices and many failed lookups. Severity comes from the fixed
table in app/dns.py. Only events are stored, never the full query log.
The device list and ids are shared with the other DNS tools (app/sources/network.py).
"""

import sqlite3
from datetime import datetime, timezone

from app import adguard_client
from app.adguard_client import AdGuardClient, AdGuardError
from app.config import settings
from app.dns import Query, list_category, process
from app.posture import cap
from app.sources import network
from app.sources.base import SourceUnavailable

PAGE_SIZE = 500
MAX_PAGES = 20  # at most 10,000 queries per poll
CURSOR_KEY = "adguard_querylog_cursor"


class AdGuardSource:
    """Every device that uses AdGuard Home for DNS."""

    name = "adguard"
    slot = "network"
    title = "AdGuard"
    label = network.LABEL
    id_prefix = network.ID_PREFIX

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
        return network.network_devices(conn, named, groups, now)

    def collect(self, conn: sqlite3.Connection, now: datetime) -> int:
        """Read the query log back to where the last poll stopped, and store new events."""
        cursor = network.read_cursor(conn, CURSOR_KEY)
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
        queries = [q for q in (to_query(e, list_names, named) for e in entries) if q]
        with conn:  # events and where reading stopped are saved together, so a restart never repeats them
            count = process(conn, queries, baseline=cursor is None)
            network.save_cursor(conn, CURSOR_KEY, time_key(entries[-1]["time"]))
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


def to_query(entry: dict, list_names: dict[int, str], client_names: dict[str, str]) -> Query | None:
    """One AdGuard query log entry as a `Query` for app/dns.py, or None if it has no client."""
    address = entry.get("client")
    if not address:
        return None
    return Query(
        when=to_datetime(entry["time"]),
        client=address,
        name=client_names.get(address) or (entry.get("client_info") or {}).get("name") or None,
        domain=(entry.get("question") or {}).get("name"),
        blocked=block_category(entry, list_names),
        failed=entry.get("status") == "NXDOMAIN",
    )


def block_category(entry: dict, list_names: dict[int, str]) -> str | None:
    """Why AdGuard blocked a lookup ("threat", "risky", "bypass", "ads"), or None if it did not."""
    reason = entry.get("reason") or ""
    if reason == "FilteredSafeBrowsing":
        return "threat"
    if reason in ("FilteredParental", "FilteredBlockedService"):
        return "risky"
    if reason != "FilteredBlackList":
        return None
    rules = entry.get("rules") or [{}]
    list_id = rules[0].get("filter_list_id")
    if list_id in (None, 0):  # the user's own custom rules
        return "risky"
    return list_category(list_names.get(list_id, ""))


def time_key(value: str) -> str:
    """AdGuard times have 0-9 decimal places; pad them so the strings sort in time order."""
    head, _, rest = value.rstrip("Z").partition(".")
    return f"{head}.{rest.ljust(9, '0')[:9]}Z"


def to_datetime(value: str) -> datetime:
    """An AdGuard time as a UTC datetime (to the microsecond)."""
    return datetime.fromisoformat(time_key(value)[:26]).replace(tzinfo=timezone.utc)


def known_clients(body: dict) -> tuple[dict[str, str], dict[str, list[str]]]:
    """From AdGuard's client list: every address it has a name for, and the named clients' addresses.

    Named (persistent) clients win over names AdGuard found itself.
    """
    named: dict[str, str] = {}
    groups: dict[str, list[str]] = {}
    for client in body.get("clients") or []:
        name = cap(client.get("name"))
        addresses = [i for i in client.get("ids") or [] if network.is_address(i)]
        if name and addresses:
            groups[name] = addresses
            for address in addresses:
                named[address] = name
    for client in body.get("auto_clients") or []:
        if network.is_address(client.get("ip") or "") and client.get("name"):
            named.setdefault(client["ip"], cap(client["name"]))
    return named, groups
