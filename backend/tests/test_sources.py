"""Contract tests every source adapter must pass, plus the registry that picks them.

A new adapter (e.g. for the network slot) is added to ADAPTERS below with fake
tool data; it then has to pass the same tests as Wazuh and Headwind.
"""

import json
from datetime import datetime, timezone

import pytest

from app.config import Settings
from app.db import connect
from app.headwind_client import HeadwindError
from app.sources import registry
from app.sources.base import SLOTS, SourceUnavailable
from app.adguard_client import AdGuardError
from app.pihole_client import PiholeError
from app.sources.adguard import AdGuardSource
from app.sources.headwind import HeadwindSource
from app.sources.pihole import PiholeSource
from app.sources.wazuh import WazuhSource
from app.wazuh_client import Agent, WazuhError

NOW = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
DEVICE_KEYS = {"id", "name", "kind", "os", "ip", "mac", "status", "source", "lastSeen",
               "position", "alerts", "alertCounts", "hiddenCount", "mock"}


class FakeWazuh:
    """Plays the Wazuh Server API: one agent, or an error."""

    def __init__(self, error: str | None = None) -> None:
        self.error = error

    def get_agents(self):
        if self.error:
            raise WazuhError(self.error)
        return [Agent("001", "monitor1", "192.168.1.12", "active", "Windows 11", "10", "2026-11-27T11:59:00+00:00")]

    def get_mac(self, agent):
        return "AA:BB:CC:DD:EE:FF"

    def get_tailscale_ip(self, agent):
        return ""


class FakeHeadwind:
    """Plays Headwind's device search: one phone, or an error."""

    def __init__(self, error: str | None = None) -> None:
        self.error = error

    def search_devices(self):
        if self.error:
            raise HeadwindError(self.error)
        return [{"number": "realphone", "description": "samsung galaxy", "androidVersion": "11",
                 "lastUpdate": int(NOW.timestamp() * 1000),
                 "info": {"applications": [{"pkg": "com.android.chrome", "version": "158"}]}}]


def wazuh(tmp_path, error=None):
    alerts = tmp_path / "alerts.json"
    alerts.write_text(json.dumps({"timestamp": "2026-11-27T11:00:00.000+0000", "id": "1795.1",
                                  "rule": {"id": "60122", "level": 5, "description": "Logon failure"},
                                  "agent": {"id": "001"}}) + "\n")
    return WazuhSource(client=FakeWazuh(error), alerts_path=str(alerts))


def headwind(tmp_path, error=None):
    return HeadwindSource(client=FakeHeadwind(error))


# Every adapter, built with fake tool data. Add new adapters here.
class FakeAdGuard:
    """Plays AdGuard Home: one named client and one query, or an error."""

    def __init__(self, error: str | None = None) -> None:
        self.error = error

    def _check(self):
        if self.error:
            raise AdGuardError(self.error)

    def clients(self):
        self._check()
        return {"clients": [{"name": "samsung galaxy", "ids": ["100.64.0.2"]}], "auto_clients": []}

    def filter_lists(self):
        self._check()
        return {"filters": [{"id": 1, "name": "AdGuard DNS filter"}]}

    def query_log(self, limit=500, older_than=None):
        self._check()
        entry = {"time": "2026-11-27T11:00:00.000000000Z", "client": "100.64.0.2",
                 "question": {"name": "example.test"}, "reason": "NotFilteredNotFound", "status": "NOERROR"}
        return {"data": [] if older_than else [entry], "oldest": entry["time"]}


def adguard(tmp_path, error=None):
    return AdGuardSource(client=FakeAdGuard(error))


class FakePihole:
    """Plays Pi-hole: one client with a comment and one query, or an error at login."""

    def __init__(self, error: str | None = None) -> None:
        self.error = error

    def __enter__(self):
        if self.error:
            raise PiholeError(self.error)
        return self

    def __exit__(self, *exc_info):
        pass

    def clients(self):
        return {"clients": [{"client": "100.64.0.2", "comment": "samsung galaxy"}]}

    def lists(self):
        return {"lists": [{"id": 1, "type": "block", "address": "https://example.test/StevenBlack/hosts"}]}

    def queries(self, since=None, length=500, start=0, cursor=None):
        query = {"id": 1, "time": NOW.timestamp() - 3600, "domain": "example.test", "status": "FORWARDED",
                 "client": {"ip": "100.64.0.2", "name": None}, "reply": {"type": "IP"}, "list_id": None}
        return {"queries": [] if start else [query], "cursor": 1}


def pihole(tmp_path, error=None):
    return PiholeSource(client=FakePihole(error))


ADAPTERS = {"wazuh": wazuh, "headwind": headwind, "adguard": adguard, "pihole": pihole}


@pytest.fixture(params=sorted(ADAPTERS))
def make(request, tmp_path):
    """Builds the adapter under test: make() works, make(error="...") cannot reach its tool."""
    return lambda error=None: ADAPTERS[request.param](tmp_path, error)


@pytest.fixture
def conn(tmp_path):
    return connect(tmp_path / "test.db")


@pytest.fixture(autouse=True)
def own_database(tmp_path, monkeypatch):
    """Every test here uses its own database, so choices saved on the Customize page do not leak in."""
    monkeypatch.setattr(registry.settings, "database_path", str(tmp_path / "choices.db"))


# ---- The contract ----

def test_adapter_describes_itself(make):
    source = make()

    assert source.slot in SLOTS
    assert source.name == source.name.lower() and " " not in source.name
    assert source.title and source.label and source.id_prefix
    assert source.poll_seconds is None or source.poll_seconds > 0


def test_devices_have_the_frontend_shape(make, conn):
    source = make()

    devices = source.devices(conn, NOW)

    assert devices, "the fake tool has one device"
    for device in devices:
        assert DEVICE_KEYS <= set(device)
        assert device["id"].startswith(source.id_prefix)
        assert device["source"] == source.label
        assert device["status"] in ("online", "offline")
        assert set(device["alertCounts"]) == {"low", "medium", "high"}


def test_collect_stores_events_once(make, conn):
    source = make()

    first = source.collect(conn, NOW)
    second = source.collect(conn, NOW)

    assert isinstance(first, int) and first >= 0
    assert second == 0  # collecting the same data again adds nothing


def test_unreachable_tool_raises_source_unavailable(make, conn):
    source = make(error="tool is down")

    with pytest.raises(SourceUnavailable, match="tool is down"):
        source.devices(conn, NOW)


# ---- The registry ----

def test_every_registered_adapter_matches_its_slot_and_name():
    prefixes = {}  # slot -> the id prefixes of its adapters
    for slot, adapters in registry.SOURCES.items():
        assert slot in SLOTS
        for name, adapter in adapters.items():
            assert adapter.slot == slot and adapter.name == name
            prefixes.setdefault(slot, set()).add(adapter.id_prefix)
    every = [p for slot_prefixes in prefixes.values() for p in slot_prefixes]
    assert len(every) == len(set(every)), "two slots must never share a device id prefix"
    # The network tools share one prefix on purpose: a DNS device keeps its id when the tool is swapped.
    assert prefixes["network"] == {"dns-"}


def choose(monkeypatch, host: str, mobile: str, network: str) -> list:
    """Set the three slot choices (as .env would) and return the adapters they give."""
    monkeypatch.setattr(registry, "_active", None)
    monkeypatch.setattr(registry.settings, "host_source", host)
    monkeypatch.setattr(registry.settings, "mobile_source", mobile)
    monkeypatch.setattr(registry.settings, "network_source", network)
    return registry.active_sources()


def test_defaults_are_wazuh_headwind_and_no_network_source(monkeypatch):
    fields = Settings.model_fields
    defaults = [fields[f"{slot}_source"].default for slot in SLOTS]

    assert defaults == ["wazuh", "headwind", "none"]
    assert [(s.slot, s.name) for s in choose(monkeypatch, *defaults)] == [("host", "wazuh"), ("mobile", "headwind")]


def test_none_leaves_a_slot_empty(monkeypatch):
    assert [s.name for s in choose(monkeypatch, "wazuh", "none", "none")] == ["wazuh"]


def test_names_are_not_case_sensitive(monkeypatch):
    assert choose(monkeypatch, " Wazuh ", "none", "none")[0].name == "wazuh"


def test_unknown_tool_gives_a_clear_error(monkeypatch):
    with pytest.raises(registry.UnknownSource, match="HOST_SOURCE=crowdstrike .* choose one of: wazuh, none"):
        choose(monkeypatch, "crowdstrike", "headwind", "none")
