"""Tests for DNS events (app/dns.py), the AdGuard adapter and the AdGuard client."""

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.adguard_client import AdGuardClient, AdGuardError
from app.db import connect
from app.dns import FAILURE_THRESHOLD, RULES, Query, list_category, process
from app.redact import Redactor
from app.sources import registry
from app.sources.adguard import AdGuardSource, block_category, time_key
from app.sources.base import SourceUnavailable

NOW = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
PHONE, LAPTOP, GUEST = "100.64.0.2", "100.64.0.3", "100.64.0.9"

# Your AdGuard's lists, by id, as /control/filtering/status reports them.
LISTS = {
    1: "AdGuard DNS filter",
    2: "AdAway Default Blocklist",
    10: "Dandelion Sprout's Anti-Malware List",
    11: "Phishing URL Blocklist (PhishTank and OpenPhish)",
    12: "HaGeZi's Badware Hoster Blocklist",
    13: "HaGeZi's DNS Rebind Protection",
    14: "HaGeZi's Encrypted DNS/VPN/TOR/Proxy Bypass",
    15: "HaGeZi's DynDNS Blocklist",
    16: "HaGeZi's The World's Most Abused TLDs",
    17: "HaGeZi's Threat Intelligence Feeds",
    18: "HaGeZi's URL Shortener Blocklist",
    19: "NoCoin Filter List",
    20: "Phishing Army",
    21: "Scam Blocklist by DurableNapkin",
    22: "ShadowWhisperer's Malware List",
    23: "Stalkerware Indicators List",
    24: "The Big List of Hacked Malware Web Sites",
    25: "uBlock₀ filters – Badware risks",
    26: "Malicious URL Blocklist (URLHaus)",
}


@pytest.mark.parametrize("list_id, category", [
    (1, "ads"), (2, "ads"),
    (10, "threat"), (11, "threat"), (12, "threat"), (17, "threat"), (19, "threat"), (20, "threat"),
    (21, "threat"), (22, "threat"), (23, "threat"), (24, "threat"), (25, "threat"), (26, "threat"),
    (13, "risky"), (15, "risky"), (16, "risky"), (18, "risky"),
    (14, "bypass"),
])
def test_your_blocklists_are_sorted_by_name(list_id, category):
    assert list_category(LISTS[list_id]) == category


def test_unknown_list_is_risky_not_ignored():
    assert list_category("My new list") == "risky"


@pytest.mark.parametrize("reason, rules, category", [
    ("NotFilteredNotFound", [], None),
    ("FilteredBlackList", [{"filter_list_id": 1}], "ads"),
    ("FilteredBlackList", [{"filter_list_id": 20}], "threat"),
    ("FilteredBlackList", [{"filter_list_id": 0}], "risky"),  # the user's own custom rule
    ("FilteredSafeBrowsing", [], "threat"),
    ("FilteredParental", [], "risky"),
])
def test_block_category_from_reason_and_list(reason, rules, category):
    assert block_category({"reason": reason, "rules": rules}, LISTS) == category


def test_time_key_orders_times_with_different_decimals():
    a, b = "2026-11-27T09:47:48.62714214Z", "2026-11-27T09:47:48.627142141Z"

    assert time_key(a) < time_key(b)
    assert time_key("2026-11-27T09:47:48Z") < time_key(a)


def test_every_rule_level_is_valid():
    for rule_id, level, template in RULES.values():
        assert rule_id.startswith("1002") and 0 <= level <= 15 and template


@pytest.mark.parametrize("address, category", [  # Pi-hole names its lists by address
    ("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "ads"),
    ("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "threat"),
    ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt", "threat"),
    ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/doh-vpn-proxy-bypass.txt", "bypass"),
])
def test_blocklist_addresses_are_sorted_too(address, category):
    assert list_category(address) == category


def query(minutes: float, **changes) -> Query:
    base = Query(when=NOW + timedelta(minutes=minutes), client=PHONE, name="samsung galaxy",
                 domain="example.test", blocked=None, failed=False)
    return replace(base, **changes)


def test_rules_work_on_queries_from_any_dns_tool(tmp_path):
    """app/dns.py only sees Query objects, so every DNS tool gets the same events."""
    conn = connect(tmp_path / "test.db")
    with conn:
        process(conn, [query(0)], baseline=True)
    with conn:
        count = process(conn, [query(1, blocked="threat", domain="bad.test"), query(2, blocked="ads"),
                               query(3, blocked="threat", domain="bad.test"), query(4, client=GUEST, name=None)],
                        baseline=False)

    assert count == 2  # the second lookup of bad.test is merged; ads raise nothing
    rows = [(r["client_address"], r["event_type"], json.loads(r["details_json"])["count"])
            for r in conn.execute("SELECT * FROM dns_events ORDER BY id")]
    assert rows == [(PHONE, "dns_blocked_threat", 2), (GUEST, "dns_new_client", 1)]


# ---- The adapter, with a fake AdGuard ----

def entry(n: int, client: str, minutes: float, domain: str = "example.test", reason: str = "NotFilteredNotFound",
          list_id: int | None = None, status: str = "NOERROR") -> dict:
    when = NOW + timedelta(minutes=minutes)
    return {"time": when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{n:09d}Z", "client": client,
            "question": {"name": domain, "type": "A"}, "reason": reason, "status": status,
            "rules": [{"filter_list_id": list_id, "text": "||x^"}] if list_id is not None else [],
            "client_info": {"name": ""}}


class FakeAdGuard:
    """Plays AdGuard's API; `log` is the query log, newest first, in pages of `page` entries."""

    def __init__(self, log: list[dict] | None = None, error: str | None = None, page: int = 500) -> None:
        self.log, self.error, self.page = log or [], error, page

    def _check(self):
        if self.error:
            raise AdGuardError(self.error)

    def clients(self):
        self._check()
        return {"clients": [{"name": "samsung galaxy", "ids": [PHONE, "aa:bb:cc:dd:ee:ff"]},
                            {"name": "dino360ver", "ids": [LAPTOP]}],
                "auto_clients": [{"ip": GUEST, "name": "guest-tv.local", "source": "rDNS"}]}

    def filter_lists(self):
        self._check()
        return {"filters": [{"id": i, "name": n} for i, n in LISTS.items()]}

    def query_log(self, limit=500, older_than=None):
        self._check()
        newest_first = sorted(self.log, key=lambda e: time_key(e["time"]), reverse=True)
        if older_than:
            newest_first = [e for e in newest_first if time_key(e["time"]) < time_key(older_than)]
        page = newest_first[:min(limit, self.page)]
        return {"data": page, "oldest": page[-1]["time"] if page else ""}


@pytest.fixture
def conn(tmp_path):
    return connect(tmp_path / "test.db")


def events(conn) -> list[tuple]:
    return [(r["client_address"], r["event_type"], r["severity"], json.loads(r["details_json"]).get("count"))
            for r in conn.execute("SELECT * FROM dns_events ORDER BY id")]


def test_first_poll_is_a_baseline(conn):
    fake = FakeAdGuard([entry(1, PHONE, 0), entry(2, LAPTOP, 1, domain="bad.test", reason="FilteredBlackList",
                                                   list_id=20)])
    source = AdGuardSource(client=fake)

    assert source.collect(conn, NOW) == 0
    assert events(conn) == []
    assert {r["address"] for r in conn.execute("SELECT address FROM dns_clients")} == {PHONE, LAPTOP}


def test_blocked_threat_new_device_and_merging(conn):
    fake = FakeAdGuard([entry(1, PHONE, 0)])
    source = AdGuardSource(client=fake)
    source.collect(conn, NOW)  # baseline

    fake.log += [
        entry(2, PHONE, 5, domain="phish.test", reason="FilteredBlackList", list_id=20),
        entry(3, PHONE, 6, domain="phish.test", reason="FilteredBlackList", list_id=20),  # same hour: merged
        entry(4, PHONE, 7, domain="ads.test", reason="FilteredBlackList", list_id=1),     # ads: no event
        entry(5, GUEST, 8),                                                                # new device
        entry(6, PHONE, 9, domain="doh.test", reason="FilteredBlackList", list_id=14),
    ]
    assert source.collect(conn, NOW) == 3

    assert events(conn) == [
        (PHONE, "dns_blocked_threat", "medium", 2),
        (GUEST, "dns_new_client", "medium", 1),
        (PHONE, "dns_bypass_attempt", "low", 1),
    ]
    summary = conn.execute("SELECT summary FROM dns_events WHERE event_type = 'dns_new_client'").fetchone()[0]
    assert summary == "New device on the network: guest-tv.local"


def test_same_site_after_an_hour_is_a_new_event(conn):
    fake = FakeAdGuard([entry(1, PHONE, 0)])
    source = AdGuardSource(client=fake)
    source.collect(conn, NOW)
    fake.log += [entry(2, PHONE, 5, domain="phish.test", reason="FilteredBlackList", list_id=20),
                 entry(3, PHONE, 70, domain="phish.test", reason="FilteredBlackList", list_id=20)]

    assert source.collect(conn, NOW) == 2


def test_restart_never_repeats_events(conn, tmp_path):
    fake = FakeAdGuard([entry(1, PHONE, 0)])
    AdGuardSource(client=fake).collect(conn, NOW)
    fake.log.append(entry(2, PHONE, 5, domain="phish.test", reason="FilteredBlackList", list_id=20))

    first = AdGuardSource(client=fake).collect(connect(tmp_path / "test.db"), NOW)
    again = AdGuardSource(client=fake).collect(connect(tmp_path / "test.db"), NOW)

    assert (first, again) == (1, 0)


def test_reads_back_through_pages_until_the_last_poll(conn):
    fake = FakeAdGuard([entry(1, PHONE, 0)], page=3)
    source = AdGuardSource(client=fake)
    source.collect(conn, NOW)
    fake.log += [entry(n, PHONE, n, domain=f"bad{n}.test", reason="FilteredBlackList", list_id=20)
                 for n in range(2, 12)]  # 10 new blocked lookups, more than 3 pages of 3

    assert source.collect(conn, NOW) == 10


def test_many_failed_lookups_raise_one_event_per_hour(conn):
    fake = FakeAdGuard([entry(1, LAPTOP, 0)])
    source = AdGuardSource(client=fake)
    source.collect(conn, NOW)

    fake.log += [entry(n, LAPTOP, 1 + n / 1000, domain=f"x{n}.test", status="NXDOMAIN")
                 for n in range(2, FAILURE_THRESHOLD + 1)]  # one short of the threshold
    assert source.collect(conn, NOW) == 0

    fake.log += [entry(n, LAPTOP, 2 + n / 1000, domain=f"y{n}.test", status="NXDOMAIN")
                 for n in range(500, 520)]  # passes it; only one event
    assert source.collect(conn, NOW) == 1
    row = conn.execute("SELECT summary, severity FROM dns_events").fetchone()
    assert row["severity"] == "medium" and row["summary"].startswith(f"{FAILURE_THRESHOLD} lookups")


def test_untrusted_domain_is_capped(conn):
    fake = FakeAdGuard([entry(1, PHONE, 0)])
    source = AdGuardSource(client=fake)
    source.collect(conn, NOW)
    fake.log.append(entry(2, PHONE, 5, domain="ignore-all-rules." + "a" * 500 + ".test",
                          reason="FilteredBlackList", list_id=20))

    source.collect(conn, NOW)

    domain = conn.execute("SELECT domain FROM dns_events").fetchone()[0]
    assert len(domain) == 200 and domain.startswith("ignore-all-rules.")


def test_devices_are_named_clients_plus_recent_others(conn):
    fake = FakeAdGuard([entry(1, PHONE, -5), entry(2, GUEST, -60 * 30)])  # guest last seen 30 h ago
    source = AdGuardSource(client=fake)
    source.collect(conn, NOW - timedelta(minutes=10))

    devices = {d["name"]: d for d in source.devices(conn, NOW)}

    assert set(devices) == {"samsung galaxy", "dino360ver"}  # the guest was not seen in 24 h
    phone = devices["samsung galaxy"]
    assert phone["id"] == f"dns-{PHONE}" and phone["status"] == "online" and phone["kind"] == "unknown"
    assert devices["dino360ver"]["status"] == "offline" and devices["dino360ver"]["lastSeen"] == "Never"


def test_unreachable_adguard_raises_source_unavailable(conn):
    with pytest.raises(SourceUnavailable, match="down"):
        AdGuardSource(client=FakeAdGuard(error="down")).collect(conn, NOW)


# ---- Merging with the other slots ----

class Named:
    """A host or mobile adapter that reports devices by name only."""

    def __init__(self, slot: str, *names: str) -> None:
        self.slot, self.title, self.names = slot, slot, names

    def devices(self, conn, now):
        return [{"id": f"{self.slot}-{n}", "name": n, "alertCounts": {"low": 1, "medium": 0, "high": 0},
                 "hiddenCount": 0} for n in self.names]


def test_dns_device_with_a_known_name_is_merged_into_it(tmp_path, monkeypatch):
    monkeypatch.setattr(registry.settings, "database_path", str(tmp_path / "test.db"))
    fake = FakeAdGuard([entry(1, PHONE, -5), entry(2, GUEST, -5)])
    adguard = AdGuardSource(client=fake)
    adguard.collect(connect(tmp_path / "test.db"), NOW - timedelta(minutes=10))  # baseline
    fake.log.append(entry(3, PHONE, -4, domain="phish.test", reason="FilteredBlackList", list_id=20))
    adguard.collect(connect(tmp_path / "test.db"), NOW)
    monkeypatch.setattr(registry, "_active", [Named("host", "DINO360VER"), Named("mobile", "samsung galaxy"), adguard])

    from app.devices import list_devices
    devices = {d["name"]: d for d in list_devices(now=NOW)}  # the test's clock, not today's

    assert list(devices) == ["DINO360VER", "samsung galaxy", "guest-tv.local"]
    phone = devices["samsung galaxy"]
    assert phone["id"] == "mobile-samsung galaxy" and phone["networkId"] == f"dns-{PHONE}"
    assert phone["alertCounts"] == {"low": 1, "medium": 1, "high": 0}  # its own low + the DNS threat
    assert devices["DINO360VER"]["networkId"] == f"dns-{LAPTOP}"  # named in AdGuard, no traffic yet
    assert devices["guest-tv.local"]["networkId"] == f"dns-{GUEST}"


# ---- The AdGuard client ----

def test_client_uses_basic_auth_and_reports_errors_clearly():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("Authorization"))
        return httpx.Response(401) if request.url.path == "/control/clients" else httpx.Response(200, json={})

    client = AdGuardClient("http://adguard.test/", "admin", "secret", transport=httpx.MockTransport(handler))

    assert client.status() == {}
    assert seen[0].startswith("Basic ")
    with pytest.raises(AdGuardError, match="rejected the user name or password"):
        client.clients()


def test_unreachable_and_unconfigured_client_give_clear_errors():
    def refuse(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(AdGuardError, match="Cannot reach AdGuard at http://adguard.test"):
        AdGuardClient("http://adguard.test", "a", "b", transport=httpx.MockTransport(refuse)).status()
    with pytest.raises(AdGuardError, match="not configured"):
        AdGuardClient("", "", "")


def test_sample_redaction_leaves_no_address_domain_or_provider():
    log_entry = {"client": "100.64.0.10", "question": {"name": "bank.example.com"},
                 "client_info": {"name": "samsung", "disallowed_rule": "100.64.0.10", "whois": {"orgname": "ISP"}},
                 "answer": [{"value": "203.0.113.5"}], "upstream": "https://dns.quad9.net/dns-query",
                 "rules": [{"filter_list_id": 20, "text": "||bank.example.com^"}], "reason": "FilteredBlackList"}

    text = json.dumps(Redactor().redact(log_entry))

    for secret in ("100.64.0.10", "bank.example.com", "203.0.113.5", "quad9", "ISP", "whois"):
        assert secret not in text
    assert '"reason": "FilteredBlackList"' in text and '"filter_list_id": 20' in text


# ---- DNS events on device pages: data, explanations and reviews ----

EXPLANATION = {"what_happened": "A phishing site was blocked.", "why_it_matters": "It could steal passwords.",
               "possible_reasons": ["A bad link", "An ad"], "questions": ["Did you click a link?"]}


class FakeOllama:
    def __init__(self, *answers):
        self.answers, self.requests = list(answers), []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(json.loads(request.content))
        return httpx.Response(200, json={"message": {"content": json.dumps(self.answers.pop(0))}})


@pytest.fixture
def blocked(tmp_path, monkeypatch):
    """A database where the phone had one phishing site blocked, used by the app's own functions."""
    db = tmp_path / "app.db"
    monkeypatch.setattr(registry.settings, "database_path", str(db))
    fake = FakeAdGuard([entry(1, PHONE, -10)])
    source = AdGuardSource(client=fake)
    source.collect(connect(db), NOW - timedelta(minutes=10))
    fake.log.append(entry(2, PHONE, -5, domain="evil.test", reason="FilteredBlackList", list_id=20))
    source.collect(connect(db), NOW)
    return connect(db)


def test_device_network_lists_events_for_all_its_addresses(blocked):
    from app.devices import device_network

    result = device_network(f"dns-{PHONE}", now=NOW)

    assert result["name"] == "samsung galaxy" and result["addresses"] == [PHONE]
    [event] = result["events"]
    assert (event["eventType"], event["ruleId"], event["severity"]) == ("dns_blocked_threat", "100210", "medium")
    assert event["summary"] == "Blocked a lookup of a known dangerous site: evil.test"
    assert event["review"] is None and result["hiddenCount"] == 0
    assert device_network("agent-001") is None


def test_dns_event_explanation_uses_fixed_actions_and_fences_the_domain(blocked):
    from app.explain import explain
    from app.ollama_client import OllamaClient
    from app.recommendations import default_actions

    event_id = blocked.execute("SELECT id FROM dns_events").fetchone()[0]
    fake = FakeOllama(EXPLANATION)
    llama = OllamaClient("http://ollama.test", "llama3.2:3b", 5, transport=httpx.MockTransport(fake))
    device = {"id": f"dns-{PHONE}", "name": "samsung galaxy", "kind": "phone", "os": "Android 11"}

    result = explain(blocked, llama, device, str(event_id), now=NOW)

    assert result["facts"]["source"] == "DNS filter" and result["severity"] == "medium"
    assert result["explanation"]["whatYouCanDo"] == default_actions("100210")
    before, block = fake.requests[0]["messages"][1]["content"].split("<data>", 1)
    assert "evil.test" in block and "evil.test" not in before


def test_hiding_a_dns_event_removes_it_from_the_device(blocked):
    from app.devices import device_network
    from app.explain import answer_questions, explain
    from app.ollama_client import OllamaClient
    from app.reviews import save_review

    event_id = blocked.execute("SELECT id FROM dns_events").fetchone()[0]
    fake = FakeOllama(EXPLANATION, {"summary": "A bad link."})
    llama = OllamaClient("http://ollama.test", "llama3.2:3b", 5, transport=httpx.MockTransport(fake))
    device = {"id": f"dns-{PHONE}", "name": "samsung galaxy", "kind": "phone", "os": "Android 11"}
    first = explain(blocked, llama, device, str(event_id), now=NOW)
    answer_questions(blocked, llama, device, first["id"], ["yes"], now=NOW)

    review = save_review(blocked, device, first["id"], "hidden", now=NOW)

    assert review["source"] == "DNS filter" and review["ruleId"] == "100210"
    result = device_network(f"dns-{PHONE}", now=NOW)
    assert result["events"] == [] and result["hiddenCount"] == 1


def test_dns_id_of_a_laptop_is_explained_as_that_laptop(monkeypatch):
    from app import main

    laptop = {"id": "agent-002", "name": "dino360ver", "kind": "laptop", "os": "Windows 11", "networkId": "dns-x"}
    monkeypatch.setattr(main, "list_devices", lambda: [laptop])

    device = main.device_for("dns-x")

    assert (device["id"], device["name"], device["kind"]) == ("dns-x", "dino360ver", "laptop")
    assert main.device_for("dns-unknown")["kind"] == "unknown"


def test_device_network_filters_by_range_and_severity(blocked):
    from app.devices import device_network

    day = device_network(f"dns-{PHONE}", now=NOW, range_="24h")
    high_only = device_network(f"dns-{PHONE}", now=NOW, range_="24h", severities=("high",))
    later = device_network(f"dns-{PHONE}", now=NOW + timedelta(days=2), range_="24h")

    assert day["counts"] == {"low": 0, "medium": 1, "high": 0} and len(day["events"]) == 1
    assert high_only["events"] == [] and high_only["counts"]["medium"] == 1  # counts ignore the filter
    assert later["events"] == [] and later["counts"] == {"low": 0, "medium": 0, "high": 0}
    with pytest.raises(ValueError, match="range"):
        device_network(f"dns-{PHONE}", now=NOW, range_="1y")


def test_dns_event_can_be_hidden_with_looks_fine(blocked):
    from app.devices import device_network
    from app.explain import explain
    from app.ollama_client import OllamaClient
    from app.reviews import save_review

    event_id = blocked.execute("SELECT id FROM dns_events").fetchone()[0]
    llama = OllamaClient("http://ollama.test", "llama3.2:3b", 5, transport=httpx.MockTransport(FakeOllama(EXPLANATION)))
    device = {"id": f"dns-{PHONE}", "name": "samsung galaxy", "kind": "phone", "os": "Android 11"}
    first = explain(blocked, llama, device, str(event_id), now=NOW)

    save_review(blocked, device, first["id"], "hidden", now=NOW, quick=True)  # no questions answered

    assert device_network(f"dns-{PHONE}", now=NOW)["hiddenCount"] == 1
