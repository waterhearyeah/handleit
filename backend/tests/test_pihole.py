"""Tests for the Pi-hole adapter (app/sources/pihole.py) and client (app/pihole_client.py).

The query shapes follow a real Pi-hole v6 answer (samples/pihole_queries.json).
The DNS rules themselves are tested once, in test_dns.py, for every DNS tool.
"""

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.db import connect
from app.dns import FAILURE_THRESHOLD
from app.pihole_client import PiholeClient, PiholeError
from app.redact import Redactor
from app.sources import pihole as pihole_source
from app.sources.base import SourceUnavailable
from app.sources.catalog import CATALOG
from app.sources.overview import tool_view
from app.sources.pihole import PiholeSource, block_category, to_query

NOW = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
PHONE, LAPTOP, GUEST = "100.64.0.2", "100.64.0.3", "100.64.0.9"

# Your Pi-hole's blocklists, by id, as /api/lists reports them.
LISTS = {
    1: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    3: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
}
ADS, MALWARE = -3, -5  # how Pi-hole reports a match on list 1 and list 3: -(id + 2)


@pytest.mark.parametrize("status, list_id, category", [
    ("FORWARDED", None, None),
    ("CACHE", None, None),
    ("GRAVITY", ADS, "ads"),
    ("GRAVITY", MALWARE, "threat"),
    ("GRAVITY_CNAME", MALWARE, "threat"),
    ("GRAVITY", -99, "risky"),  # a list that is gone: never ignored
    ("GRAVITY", None, "risky"),
    ("DENYLIST", 4, "risky"),  # the user's own rule
    ("REGEX", 2, "risky"),
    ("EXTERNAL_BLOCKED_NXRA", None, "risky"),  # the upstream DNS server blocked it
    ("SPECIAL_DOMAIN", None, None),  # Firefox's check on every start, not an attack
])
def test_block_category_from_status_and_list(status, list_id, category):
    assert block_category({"status": status, "list_id": list_id}, LISTS) == category


def query(n: int, client: str, minutes: float, domain: str = "example.test", status: str = "FORWARDED",
          list_id: int | None = None, reply: str = "IP") -> dict:
    """One query as Pi-hole's /api/queries gives it."""
    return {"id": n, "time": (NOW + timedelta(minutes=minutes)).timestamp() + n / 1e6, "type": "A",
            "domain": domain, "status": status, "client": {"ip": client, "name": None},
            "reply": {"type": reply, "time": 0.01}, "list_id": list_id, "upstream": None}


def test_to_query_uses_the_comment_name_and_skips_pihole_itself():
    found = to_query(query(1, PHONE, 0, reply="NXDOMAIN"), LISTS, {PHONE: "samsung galaxy"})

    assert (found.client, found.name, found.domain, found.failed) == (PHONE, "samsung galaxy", "example.test", True)
    assert found.when == NOW + timedelta(microseconds=1)
    assert to_query(query(2, "127.0.0.1", 0, "local.api.ftl"), LISTS, {}) is None
    assert to_query(query(3, "::1", 0), LISTS, {}) is None


# ---- The adapter, with a fake Pi-hole ----

class FakePihole:
    """Plays Pi-hole's API: `log` holds every query; answers come newest first, like Pi-hole."""

    def __init__(self, log: list[dict] | None = None, error: str | None = None) -> None:
        self.log, self.error, self.sessions = log or [], error, 0
        self.on_lists: dict[str, list[int]] = {}  # domain -> every list holding it
        self.lookups: list[str] = []  # domains handleit asked about

    def __enter__(self):
        if self.error:
            raise PiholeError(self.error)
        self.sessions += 1
        return self

    def __exit__(self, *exc_info):
        self.sessions -= 1

    def clients(self):
        return {"clients": [{"client": PHONE, "comment": "samsung galaxy"},
                            {"client": LAPTOP, "comment": "dino360ver"},
                            {"client": "aa:bb:cc:dd:ee:ff", "comment": "set up by MAC"}]}

    def lists(self):
        return {"lists": [{"id": i, "type": "block", "address": a, "comment": None} for i, a in LISTS.items()]}

    def lists_with(self, domain):
        self.lookups.append(domain)
        return {"search": {"gravity": [{"id": i, "type": "block", "enabled": True}
                                       for i in self.on_lists.get(domain, [])]}}

    def queries(self, since=None, length=500, start=0, cursor=None):
        rows = sorted(self.log, key=lambda q: q["id"], reverse=True)
        if cursor is not None:
            rows = [q for q in rows if q["id"] <= cursor]
        if since is not None:
            rows = [q for q in rows if q["time"] >= since]
        newest = cursor if cursor is not None else (rows[0]["id"] if rows else 0)
        return {"queries": rows[start:start + length], "cursor": newest}


@pytest.fixture
def conn(tmp_path):
    return connect(tmp_path / "test.db")


def events(conn) -> list[tuple]:
    return [(r["client_address"], r["event_type"], r["severity"], json.loads(r["details_json"]).get("count"))
            for r in conn.execute("SELECT * FROM dns_events ORDER BY id")]


def test_first_poll_is_a_baseline(conn):
    fake = FakePihole([query(1, PHONE, 0), query(2, LAPTOP, 1, "bad.test", "GRAVITY", MALWARE)])

    assert PiholeSource(client=fake).collect(conn, NOW) == 0

    assert events(conn) == []
    assert {r["address"] for r in conn.execute("SELECT address FROM dns_clients")} == {PHONE, LAPTOP}


def test_blocked_threat_new_device_and_merging(conn):
    fake = FakePihole([query(1, PHONE, 0)])
    source = PiholeSource(client=fake)
    source.collect(conn, NOW)  # baseline
    fake.log += [query(2, PHONE, 5, "bad.test", "GRAVITY", MALWARE), query(3, PHONE, 6, "ads.test", "GRAVITY", ADS),
                 query(4, PHONE, 7, "bad.test", "GRAVITY", MALWARE), query(5, GUEST, 8),
                 query(6, "127.0.0.1", 9, "local.api.ftl")]

    assert source.collect(conn, NOW + timedelta(minutes=10)) == 2

    assert events(conn) == [(PHONE, "dns_blocked_threat", "medium", 2), (GUEST, "dns_new_client", "medium", 1)]
    assert "127.0.0.1" not in {r["address"] for r in conn.execute("SELECT address FROM dns_clients")}
    assert fake.sessions == 0  # logged out after every poll


def test_a_domain_on_an_ads_list_and_a_malware_list_is_a_threat(conn):
    """Pi-hole names only one list per block (here the ads list), so handleit asks which lists hold it."""
    fake = FakePihole([query(1, PHONE, 0, "both.test", "GRAVITY", ADS)])
    source = PiholeSource(client=fake)
    source.collect(conn, NOW)  # baseline: no events, so no lookups
    assert fake.lookups == []
    fake.on_lists = {"both.test": [1, 3], "ads.test": [1]}
    fake.log += [query(2, PHONE, 5, "both.test", "GRAVITY", ADS), query(3, PHONE, 6, "both.test", "GRAVITY", ADS),
                 query(4, PHONE, 7, "ads.test", "GRAVITY", ADS), query(5, PHONE, 8, "bad.test", "GRAVITY", MALWARE)]

    assert source.collect(conn, NOW + timedelta(minutes=10)) == 2

    assert events(conn) == [(PHONE, "dns_blocked_threat", "medium", 2), (PHONE, "dns_blocked_threat", "medium", 1)]
    assert [r["domain"] for r in conn.execute("SELECT domain FROM dns_events ORDER BY id")] == ["both.test", "bad.test"]
    assert sorted(fake.lookups) == ["ads.test", "both.test"]  # once per domain; a threat-list block is not asked


def test_a_cname_block_is_looked_up_by_the_name_on_the_list(conn):
    fake = FakePihole([query(1, PHONE, 0)])
    source = PiholeSource(client=fake)
    source.collect(conn, NOW)
    hidden = query(2, PHONE, 5, "innocent.test", "GRAVITY_CNAME", ADS)
    hidden["cname"] = "evil.test"  # innocent.test pointed to evil.test, which is on the lists
    fake.on_lists = {"evil.test": [1, 3]}
    fake.log.append(hidden)

    assert source.collect(conn, NOW) == 1
    assert fake.lookups == ["evil.test"]
    assert block_category(hidden, LISTS, {3}) == "threat"


def test_restart_never_repeats_events(conn, tmp_path):
    fake = FakePihole([query(1, PHONE, 0)])
    PiholeSource(client=fake).collect(conn, NOW)
    fake.log.append(query(2, PHONE, 5, "bad.test", "GRAVITY", MALWARE))
    PiholeSource(client=fake).collect(conn, NOW)

    assert PiholeSource(client=fake).collect(connect(tmp_path / "test.db"), NOW) == 0  # reads the saved cursor
    assert len(events(conn)) == 1


def test_reads_back_through_pages_until_the_last_poll(conn, monkeypatch):
    monkeypatch.setattr(pihole_source, "PAGE_SIZE", 2)
    fake = FakePihole([query(1, PHONE, 0)])
    source = PiholeSource(client=fake)
    source.collect(conn, NOW)
    fake.log += [query(n, PHONE, n, f"bad{n}.test", "GRAVITY", MALWARE) for n in range(2, 9)]  # 4 pages

    assert source.collect(conn, NOW) == 7


def test_many_failed_lookups_raise_one_event(conn):
    fake = FakePihole([query(1, LAPTOP, 0)])
    source = PiholeSource(client=fake)
    source.collect(conn, NOW)
    fake.log += [query(n, LAPTOP, n / 100, f"nx{n}.test", reply="NXDOMAIN") for n in range(2, 2 + FAILURE_THRESHOLD)]

    assert source.collect(conn, NOW) == 1
    assert [e[1] for e in events(conn)] == ["dns_many_failures"]


def test_devices_are_named_clients_plus_recent_others(conn):
    fake = FakePihole([query(1, PHONE, 0)])
    source = PiholeSource(client=fake)
    source.collect(conn, NOW)
    fake.log.append(query(2, GUEST, 1))
    source.collect(conn, NOW)

    devices = {d["name"]: d for d in source.devices(conn, NOW + timedelta(minutes=2))}

    assert set(devices) == {"samsung galaxy", "dino360ver", GUEST}  # the MAC-only client is skipped
    assert devices["samsung galaxy"]["id"] == "dns-" + PHONE  # the same id AdGuard gives it
    assert devices["samsung galaxy"]["status"] == "online"
    assert devices["dino360ver"]["status"] == "offline"  # it has not asked anything


def test_unreachable_pihole_raises_source_unavailable(conn):
    source = PiholeSource(client=FakePihole(error="Cannot reach Pi-hole at http://pihole.test"))

    with pytest.raises(SourceUnavailable, match="Cannot reach Pi-hole"):
        source.collect(conn, NOW)
    with pytest.raises(SourceUnavailable, match="Cannot reach Pi-hole"):
        source.devices(conn, NOW)


# ---- The client ----

def test_client_logs_in_sends_the_session_and_logs_out():
    seen = []

    def handler(request):
        seen.append((request.method, request.url.path, request.headers.get("X-FTL-SID")))
        if request.method == "POST":
            assert json.loads(request.content) == {"password": "secret"}
            return httpx.Response(200, json={"session": {"valid": True, "sid": "abc"}})
        return httpx.Response(200, json={"clients": []})

    # The admin page's address works too: the API is beside it, at /api.
    client = PiholeClient("http://pihole.test/admin/", "secret", transport=httpx.MockTransport(handler))
    with client as api:
        api.clients()

    assert seen == [("POST", "/api/auth", None), ("GET", "/api/clients", "abc"), ("DELETE", "/api/auth", "abc")]


def test_a_domain_from_the_network_is_escaped_in_the_search_path():
    paths = []

    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "abc"}})
        if request.method == "GET":
            paths.append(request.url.raw_path)
        return httpx.Response(200, json={"search": {"gravity": []}})

    with PiholeClient("http://pihole.test", "secret", transport=httpx.MockTransport(handler)) as api:
        api.lists_with("../auth/x.test")

    assert paths == [b"/api/search/..%2Fauth%2Fx.test?partial=false"]


def test_wrong_password_unreachable_and_unconfigured_give_clear_errors():
    wrong = PiholeClient("http://pihole.test", "nope", transport=httpx.MockTransport(
        lambda request: httpx.Response(401, json={"session": {"valid": False}})))
    for _ in range(2):  # a failed login frees the client for the next try
        with pytest.raises(PiholeError, match="rejected the password"):
            with wrong:
                pass

    def refuse(request):
        raise httpx.ConnectError("connection refused")

    with pytest.raises(PiholeError, match="Cannot reach Pi-hole at http://pihole.test"):
        with PiholeClient("http://pihole.test", "x", transport=httpx.MockTransport(refuse)):
            pass
    with pytest.raises(PiholeError, match="set PIHOLE_URL and PIHOLE_PASSWORD"):
        PiholeClient("", "")


def test_sample_redaction_hides_addresses_domains_and_names():
    found = query(1, PHONE, 0, "secret-site.test", "GRAVITY", MALWARE)
    found["client"]["name"] = "phone.lan"
    redactor = Redactor()

    queries = redactor.redact([found])
    clients = redactor.redact([{"client": PHONE, "comment": "samsung galaxy"}])

    text = json.dumps([queries, clients])
    for secret in (PHONE, "secret-site.test", "phone.lan", "samsung galaxy"):
        assert secret not in text
    assert clients[0]["client"] == queries[0]["client"]["ip"]  # the same device keeps one placeholder


def test_pihole_is_a_supported_network_tool():
    view = tool_view(next(tool for tool in CATALOG if tool.name == "pihole"))

    assert view["supported"] is True
    assert [e["name"] for e in view["env"]] == ["PIHOLE_URL", "PIHOLE_PASSWORD"]
