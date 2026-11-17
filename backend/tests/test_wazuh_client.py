"""Tests for the Wazuh API client. No network: httpx.MockTransport plays Wazuh."""

import httpx
import pytest

from app.wazuh_client import WazuhClient, WazuhError

AGENTS_BODY = {
    "data": {
        "affected_items": [
            {"id": "000", "name": "wazuh-manager", "ip": "127.0.0.1", "status": "active"},
            {
                "id": "001",
                "name": "studio-laptop",
                "ip": "192.168.1.12",
                "status": "active",
                "os": {"name": "Microsoft Windows 11 Pro", "version": "10.0.26200"},
                "lastKeepAlive": "2026-11-16T10:00:00+00:00",
            },
            {"id": "002", "name": "personal-laptop", "ip": "192.168.1.18", "status": "disconnected"},
        ]
    }
}


class FakeWazuh:
    """Minimal stand-in for the Wazuh Server API that counts the calls it gets."""

    def __init__(self, reject_first_token: bool = False) -> None:
        self.logins = 0
        self.agent_calls = 0
        self.reject_first_token = reject_first_token

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/user/authenticate":
            self.logins += 1
            return httpx.Response(200, text=f"token-{self.logins}")
        if request.url.path == "/agents":
            self.agent_calls += 1
            token = request.headers["Authorization"].removeprefix("Bearer ")
            if self.reject_first_token and token == "token-1":
                return httpx.Response(401, json={"title": "Unauthorized"})
            return httpx.Response(200, json=AGENTS_BODY)
        return httpx.Response(404)


def make_client(handler) -> WazuhClient:
    return WazuhClient(
        "https://wazuh.test:55000", "user", "secret", transport=httpx.MockTransport(handler)
    )


def test_token_is_cached_between_calls():
    fake = FakeWazuh()
    client = make_client(fake)

    client.get_agents()
    client.get_agents()

    assert fake.logins == 1
    assert fake.agent_calls == 2


def test_reauthenticates_once_on_401():
    fake = FakeWazuh(reject_first_token=True)
    client = make_client(fake)

    agents = client.get_agents()

    assert fake.logins == 2  # first token rejected, second accepted
    assert fake.agent_calls == 2
    assert len(agents) == 2


def test_manager_agent_000_is_excluded():
    agents = make_client(FakeWazuh()).get_agents()

    assert [a.id for a in agents] == ["001", "002"]


def test_agent_fields_are_mapped():
    first, second = make_client(FakeWazuh()).get_agents()

    assert first.name == "studio-laptop"
    assert first.os_name == "Microsoft Windows 11 Pro"
    assert first.os_version == "10.0.26200"
    assert first.last_keep_alive == "2026-11-16T10:00:00+00:00"
    assert second.os_name == ""  # missing fields become empty strings, not errors


def test_unreachable_wazuh_gives_clear_error():
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(WazuhError, match="Cannot reach Wazuh API at https://wazuh.test:55000"):
        make_client(refuse).get_agents()


def test_wrong_password_gives_clear_error():
    def reject(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    with pytest.raises(WazuhError, match="rejected the API user name or password"):
        make_client(reject).get_agents()


def test_missing_configuration_gives_clear_error():
    with pytest.raises(WazuhError, match="not configured"):
        WazuhClient("", "", "")
