"""Turn a DNS server's queries into DNS events for the network slot.

This file knows no DNS product. Each network adapter (AdGuard Home, Pi-hole)
translates its own query log into `Query` objects; the rules below are the
same whichever tool is plugged in.

Only events and the list of devices are stored, never the full query log:
a query log is browsing history.

Severity is fixed per event type in RULES, never decided by AI. Which
blocklist stopped a lookup decides the event type, by keywords in the list's
name (LIST_CATEGORIES). Domain names come from the network and could be
chosen by an attacker, so they are capped and stored as data only.
"""

import json
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.posture import cap
from app.severity import severity_from_level

# event type -> (rule_id, level, summary template)
RULES = {
    "dns_blocked_threat": ("100210", 8, "Blocked a lookup of a known dangerous site: {domain}"),
    "dns_blocked_risky": ("100211", 4, "Blocked a lookup of a risky site: {domain}"),
    "dns_bypass_attempt": ("100212", 4, "Blocked an attempt to get around DNS filtering: {domain}"),
    "dns_new_client": ("100201", 7, "New device on the network: {name}"),
    "dns_many_failures": ("100220", 7, "{failures} lookups of names that do not exist within an hour"),
}

# Blocklist name keywords -> category, checked in this order. A list that matches
# none is treated as "risky", so a security list added later is never ignored.
LIST_CATEGORIES = [
    ("threat", r"malware|phishing|threat|scam|stalkerware|hacked|badware|malicious|nocoin|cryptojack"
               r"|urlhaus|\btif\b"),
    ("bypass", r"\b(bypass|vpn|tor|proxy|doh)\b|encrypted dns"),
    ("risky", r"abused|shortener|dyndns|rebind"),
    ("ads", r"adguard dns filter|adaway|easylist|easyprivacy|tracker|tracking|advert|\bads\b|stevenblack"),
]
CATEGORY_EVENTS = {"threat": "dns_blocked_threat", "risky": "dns_blocked_risky", "bypass": "dns_bypass_attempt"}

MERGE_WINDOW = timedelta(hours=1)  # the same device, site and event within an hour is one event
FAILURE_WINDOW = timedelta(hours=1)
FAILURE_THRESHOLD = 100  # failed lookups (NXDOMAIN) per device per hour


@dataclass(frozen=True)
class Query:
    """One DNS lookup, in the same shape whichever DNS server logged it."""

    when: datetime  # UTC
    client: str  # the address the lookup came from
    name: str | None  # the DNS server's name for that device, if it has one
    domain: str | None  # the name looked up: untrusted text from the network
    blocked: str | None  # why it was blocked: "threat", "risky", "bypass", "ads"; None if it was not
    failed: bool  # the name does not exist (NXDOMAIN)


def list_category(list_name: str) -> str:
    """The category of a blocklist, from keywords in its name (or address)."""
    name = list_name.lower()
    for category, pattern in LIST_CATEGORIES:
        if re.search(pattern, name):
            return category
    return "risky"


def most_serious(categories) -> str | None:
    """The most serious of several categories (a domain can be on more than one list), or None."""
    order = [category for category, _ in LIST_CATEGORIES]  # most serious first
    found = [c for c in categories if c in order]
    return min(found, key=order.index) if found else None


def process(conn: sqlite3.Connection, queries: list[Query], baseline: bool) -> int:
    """Store the clients and events from new queries (oldest first); return the event count.

    On the baseline (first) run, clients are recorded but no events are raised,
    so every device that already exists does not show up as "new". The caller
    commits, together with where it stopped reading.
    """
    count = 0
    for query in queries:
        address = cap(query.client)
        if not address:
            continue
        when, name = query.when, cap(query.name) or None
        if _seen(conn, address, name, when) is None and not baseline:
            count += _event(conn, address, "dns_new_client", when, None, {"name": name or address})
        if baseline:
            continue
        domain = cap(query.domain)
        if query.blocked in CATEGORY_EVENTS:
            count += _event(conn, address, CATEGORY_EVENTS[query.blocked], when, domain, {"domain": domain})
        if query.failed:
            count += _failure(conn, address, when)
    return count


def _seen(conn: sqlite3.Connection, address: str, name: str | None, when: datetime) -> sqlite3.Row | None:
    """Record that a client asked something; return its row as it was before, or None if new."""
    row = conn.execute("SELECT * FROM dns_clients WHERE address = ?", (address,)).fetchone()
    if row is None:
        conn.execute("INSERT INTO dns_clients (address, name, first_seen, last_seen) VALUES (?, ?, ?, ?)",
                     (address, name, when.isoformat(), when.isoformat()))
    else:
        conn.execute("UPDATE dns_clients SET name = COALESCE(?, name), last_seen = MAX(last_seen, ?) "
                     "WHERE address = ?", (name, when.isoformat(), address))
    return row


def _event(conn: sqlite3.Connection, address: str, event_type: str, when: datetime,
           domain: str | None, details: dict) -> int:
    """Store an event, or add to the same event from the last hour; return 1 if a new row was made."""
    since = (when - MERGE_WINDOW).isoformat()
    existing = conn.execute(
        "SELECT id, details_json FROM dns_events WHERE client_address = ? AND event_type = ? "
        "AND domain IS ? AND timestamp >= ? ORDER BY id DESC LIMIT 1",
        (address, event_type, domain, since),
    ).fetchone() if event_type != "dns_new_client" else None
    if existing:
        merged = json.loads(existing["details_json"])
        merged["count"] = merged.get("count", 1) + 1
        conn.execute("UPDATE dns_events SET details_json = ? WHERE id = ?", (json.dumps(merged), existing["id"]))
        return 0
    rule_id, level, template = RULES[event_type]
    conn.execute(
        "INSERT INTO dns_events (client_address, event_type, rule_id, level, severity, timestamp, domain, "
        "summary, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (address, event_type, rule_id, level, severity_from_level(level), when.isoformat(), domain,
         template.format(**details), json.dumps({**details, "count": 1})),
    )
    return 1


def _failure(conn: sqlite3.Connection, address: str, when: datetime) -> int:
    """Count a failed lookup; raise one event when a device reaches FAILURE_THRESHOLD within an hour."""
    row = conn.execute("SELECT failures_since, failures, failures_alerted_at FROM dns_clients WHERE address = ?",
                       (address,)).fetchone()
    since = datetime.fromisoformat(row["failures_since"]) if row["failures_since"] else None
    failures = row["failures"]
    if since is None or when - since > FAILURE_WINDOW:
        since, failures = when, 0
    failures += 1
    alerted = row["failures_alerted_at"]
    raise_now = failures >= FAILURE_THRESHOLD and (alerted is None or alerted < since.isoformat())
    conn.execute("UPDATE dns_clients SET failures_since = ?, failures = ?, failures_alerted_at = ? WHERE address = ?",
                 (since.isoformat(), failures, when.isoformat() if raise_now else alerted, address))
    return _event(conn, address, "dns_many_failures", when, None, {"failures": failures}) if raise_now else 0
