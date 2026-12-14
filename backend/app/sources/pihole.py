"""Pi-hole (v6) adapter for the network slot (DNS).

It gives the same devices and events as the AdGuard adapter: the device list
is shared (app/sources/network.py) and so are the DNS rules (app/dns.py). The
only Pi-hole part is translating its query log into `Query` objects.

Devices are Pi-hole's clients with a comment, which is the device's name
(set under Group Management > Clients), plus any other address that asked
something in the last 24 hours. Only events are stored, never the query log.
"""

import ipaddress
import sqlite3
from datetime import datetime, timezone

from app import pihole_client
from app.config import settings
from app.dns import Query, list_category, most_serious, process
from app.pihole_client import PiholeClient, PiholeError
from app.posture import cap
from app.sources import network
from app.sources.base import SourceUnavailable

PAGE_SIZE = 500
MAX_PAGES = 20  # at most 10,000 queries per poll
MAX_LIST_LOOKUPS = 200  # per poll: which lists hold a blocked domain (see _every_list)
CURSOR_KEY = "pihole_query_cursor"

# Pi-hole's reasons for blocking a lookup (the query's `status`).
ON_A_BLOCKLIST = {"GRAVITY", "GRAVITY_CNAME"}
OWN_RULES = {"DENYLIST", "REGEX", "DENYLIST_CNAME", "REGEX_CNAME"}  # the user's own deny rules
BY_UPSTREAM = {"EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL", "EXTERNAL_BLOCKED_NXRA", "EXTERNAL_BLOCKED_EDE15"}
# Not events: SPECIAL_DOMAIN (Pi-hole telling Firefox and iCloud Private Relay to keep
# using it; Firefox asks on every start) and DBBUSY (Pi-hole's database was busy).


class PiholeSource:
    """Every device that uses Pi-hole for DNS."""

    name = "pihole"
    slot = "network"
    title = "Pi-hole"
    label = network.LABEL
    id_prefix = network.ID_PREFIX

    def __init__(self, client: PiholeClient | None = None) -> None:
        """Tests pass a client; normally it comes from backend/.env."""
        self._client = client
        self.poll_seconds = settings.pihole_poll_seconds

    def _api(self) -> PiholeClient:
        if self._client is None:
            try:
                self._client = pihole_client.client_from_settings()
            except PiholeError as exc:
                raise SourceUnavailable(str(exc)) from exc
        return self._client

    def devices(self, conn: sqlite3.Connection, now: datetime) -> list[dict]:
        """One device per named Pi-hole client, and per other address seen in the last 24 hours."""
        try:
            with self._api() as api:
                named, groups = known_clients(api.clients())
        except PiholeError as exc:
            raise SourceUnavailable(str(exc)) from exc
        return network.network_devices(conn, named, groups, now)

    def collect(self, conn: sqlite3.Connection, now: datetime) -> int:
        """Read the query log back to where the last poll stopped, and store new events."""
        saved = network.read_cursor(conn, CURSOR_KEY)
        cursor = float(saved) if saved else None
        try:
            with self._api() as api:
                list_names = {item["id"]: f"{item.get('comment') or ''} {item.get('address') or ''}"
                              for item in api.lists().get("lists") or []}
                named, _ = known_clients(api.clients())
                entries = _new_entries(api, cursor)
                # The baseline raises no events, so it needs no list lookups.
                on_lists = {} if cursor is None else _every_list(api, entries, list_names)
        except PiholeError as exc:
            raise SourceUnavailable(str(exc)) from exc
        if not entries:
            return 0
        entries.sort(key=lambda e: (e["time"], e.get("id") or 0))
        queries = [q for q in (to_query(e, list_names, named, on_lists) for e in entries) if q]
        with conn:  # events and where reading stopped are saved together, so a restart never repeats them
            count = process(conn, queries, baseline=cursor is None)
            network.save_cursor(conn, CURSOR_KEY, repr(entries[-1]["time"]))
        return count


def _new_entries(api: PiholeClient, cursor: float | None) -> list[dict]:
    """Queries newer than the cursor (a Unix time); on the first run, just the newest page (the baseline)."""
    if cursor is None:
        return api.queries(length=PAGE_SIZE).get("queries") or []
    entries, newest_id = [], None
    for page_number in range(MAX_PAGES):
        body = api.queries(since=int(cursor), length=PAGE_SIZE, start=page_number * PAGE_SIZE, cursor=newest_id)
        page = body.get("queries") or []
        entries += [q for q in page if (q.get("time") or 0) > cursor]
        newest_id = body.get("cursor")
        if len(page) < PAGE_SIZE:
            break
    return entries


def _every_list(api: PiholeClient, entries: list[dict], list_names: dict[int, str]) -> dict[str, set[int]]:
    """Every enabled blocklist holding each blocked domain that does not already look like a threat.

    Pi-hole names only one list per blocked lookup, so a domain on both an ads
    list and a malware list can be reported as an ad. Asking Pi-hole which lists
    hold the domain (read-only) lets the most serious list decide. Each domain is
    looked up once, at most MAX_LIST_LOOKUPS per poll; past that, the list Pi-hole
    named is used.
    """
    found: dict[str, set[int]] = {}
    for entry in entries:
        domain = blocked_domain(entry)
        if (not domain or domain in found or len(found) >= MAX_LIST_LOOKUPS
                or entry.get("status") not in ON_A_BLOCKLIST or block_category(entry, list_names) == "threat"):
            continue
        gravity = (api.lists_with(domain).get("search") or {}).get("gravity") or []
        found[domain] = {item["id"] for item in gravity if item.get("type") == "block" and item.get("enabled")}
    return found


def blocked_domain(entry: dict) -> str | None:
    """The name on the blocklist: the domain asked for, or for a *_CNAME block the name it pointed to."""
    if (entry.get("status") or "").endswith("_CNAME") and entry.get("cname"):
        return entry["cname"]
    return entry.get("domain")


def to_query(entry: dict, list_names: dict[int, str], client_names: dict[str, str],
             on_lists: dict[str, set[int]] | None = None) -> Query | None:
    """One Pi-hole query as a `Query` for app/dns.py, or None for Pi-hole's own lookups.

    `on_lists` maps a blocked domain to every list holding it (see _every_list).
    """
    client = entry.get("client") or {}
    address = client.get("ip")
    if not address or not entry.get("time") or _is_loopback(address):
        return None
    other_lists = (on_lists or {}).get(blocked_domain(entry))
    return Query(
        when=datetime.fromtimestamp(entry["time"], timezone.utc),
        client=address,
        name=client_names.get(address) or client.get("name") or None,
        domain=entry.get("domain"),
        blocked=block_category(entry, list_names, other_lists),
        failed=(entry.get("reply") or {}).get("type") == "NXDOMAIN",
    )


def block_category(entry: dict, list_names: dict[int, str], other_lists: set[int] | None = None) -> str | None:
    """Why Pi-hole blocked a lookup ("threat", "risky", "bypass", "ads"), or None if it did not.

    A blocklist match carries the list as `list_id = -(id + 2)`: Pi-hole's FTL
    stores it that way to tell blocklists apart from the user's own rules.
    `other_lists` are further lists holding the same domain; the most serious wins.
    """
    status = entry.get("status") or ""
    if status in OWN_RULES or status in BY_UPSTREAM:  # the reason is unknown, so never ignored
        return "risky"
    if status not in ON_A_BLOCKLIST:
        return None
    list_id = entry.get("list_id")
    if list_id is None or list_id >= 0:
        return "risky"
    lists = {-list_id - 2, *(other_lists or ())}
    return most_serious(list_category(list_names.get(i, "")) for i in lists)


def known_clients(body: dict) -> tuple[dict[str, str], dict[str, list[str]]]:
    """From Pi-hole's clients: every address with a comment (its name), and each name's addresses.

    Clients set up by MAC address, host name or subnet are skipped: queries only show addresses.
    """
    named: dict[str, str] = {}
    groups: dict[str, list[str]] = {}
    for client in body.get("clients") or []:
        address, name = client.get("client") or "", cap(client.get("comment"))
        if name and network.is_address(address):
            named[address] = name
            groups.setdefault(name, []).append(address)
    return named, groups


def _is_loopback(address: str) -> bool:
    """Pi-hole's own lookups (health checks, reverse lookups) come from 127.0.0.1 or ::1."""
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False
