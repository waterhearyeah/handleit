"""Tests for the Headwind client. No network: httpx.MockTransport plays Headwind."""

import hashlib
import json

import httpx
import pytest

from app.headwind_client import HeadwindClient, HeadwindError, parse_info, redact

SEARCH_BODY = {
    "status": "OK",
    "data": {
        "devices": {
            "items": [
                {"number": "android-vm-01", "lastUpdate": 1794887000000,
                 "info": {"androidVersion": "14", "imei": "350000000000001"}},
                {"number": "realphone", "lastUpdate": 1794886000000,
                 "info": '{"androidVersion": "13", "applications": []}'},
            ],
            "totalItemsCount": 2,
        }
    },
}


class FakeHeadwind:
    """Minimal stand-in for Headwind that records logins and searches."""

    def __init__(self, reject_first_token_with: int | None = None) -> None:
        self.login_bodies: list[dict] = []
        self.searches = 0
        self.reject_first_token_with = reject_first_token_with

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/public/jwt/login":
            self.login_bodies.append(json.loads(request.content))
            return httpx.Response(200, json={"id_token": f"token-{len(self.login_bodies)}"})
        if request.url.path == "/rest/private/devices/search":
            self.searches += 1
            token = request.headers.get("Authorization", "").removeprefix("Bearer ")
            if self.reject_first_token_with and token == "token-1":
                return httpx.Response(self.reject_first_token_with)
            return httpx.Response(200, json=SEARCH_BODY)
        return httpx.Response(404)


def make_client(handler) -> HeadwindClient:
    return HeadwindClient(
        "http://headwind.test", "admin", "secret", transport=httpx.MockTransport(handler)
    )


def test_login_sends_uppercase_md5_of_the_password():
    fake = FakeHeadwind()
    make_client(fake).search_devices()

    body = fake.login_bodies[0]
    assert body["login"] == "admin"
    assert body["password"] == hashlib.md5(b"secret").hexdigest().upper()
    assert body["password"] == body["password"].upper() != "secret"


def test_token_is_cached_between_calls():
    fake = FakeHeadwind()
    client = make_client(fake)

    client.search_devices()
    client.search_devices()

    assert len(fake.login_bodies) == 1
    assert fake.searches == 2


@pytest.mark.parametrize("status", [401, 403])
def test_logs_in_again_once_when_the_token_is_rejected(status):
    fake = FakeHeadwind(reject_first_token_with=status)

    devices = make_client(fake).search_devices()

    assert len(fake.login_bodies) == 2
    assert len(devices) == 2


def test_info_is_parsed_whether_object_or_json_string():
    vm, phone = make_client(FakeHeadwind()).search_devices()

    assert vm["info"]["androidVersion"] == "14"
    assert phone["info"]["androidVersion"] == "13"


@pytest.mark.parametrize("info", [None, "", "not json", "[1, 2]", 42])
def test_bad_info_becomes_an_empty_dict(info):
    assert parse_info(info) == {}


def test_timeout_gives_clear_error():
    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    with pytest.raises(HeadwindError, match="timed out after 10s"):
        make_client(slow).search_devices()


def test_unreachable_headwind_gives_clear_error():
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(HeadwindError, match="Cannot reach Headwind at http://headwind.test"):
        make_client(refuse).search_devices()


def test_wrong_password_gives_clear_error():
    with pytest.raises(HeadwindError, match="rejected the user name or password"):
        make_client(lambda request: httpx.Response(401)).search_devices()


def test_error_status_in_the_body_is_reported():
    def error(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/login"):
            return httpx.Response(200, json={"id_token": "t"})
        return httpx.Response(200, json={"status": "ERROR", "message": "error.permission.denied"})

    with pytest.raises(HeadwindError, match="error.permission.denied"):
        make_client(error).search_devices()


def test_missing_configuration_gives_clear_error():
    with pytest.raises(HeadwindError, match="not configured"):
        HeadwindClient("", "", "")


def test_redact_hides_identifiers_at_any_depth_and_keeps_empty_ones():
    device = {
        "number": "realphone",
        "imei": "350000000000001",
        "phone": "",
        "info": {"serial": "R58N123", "mac": "02:00:00:00:00:00", "model": "Pixel 7",
                 "location": {"lat": 3.1, "lon": 101.6}},
    }

    out = redact(device)

    assert out["number"] == "realphone"
    assert out["imei"] == "<redacted>"
    assert out["phone"] == ""  # empty stays empty, so the sample shows the field exists
    assert out["info"]["serial"] == out["info"]["mac"] == "<redacted>"
    assert out["info"]["location"] == {"lat": "<redacted>", "lon": "<redacted>"}
    assert out["info"]["model"] == "Pixel 7"
    assert device["imei"] == "350000000000001"  # the original is not changed
