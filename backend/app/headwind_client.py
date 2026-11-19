"""Read-only client for the Headwind MDM server.

Only two endpoints are ever called: the login and the device search. Nothing
here pushes, configures or changes anything on the server or the devices.

Quick checks from the backend folder:
    python -m app.headwind_client                 list devices
    python -m app.headwind_client --save-sample   write samples/headwind_devices.json
"""

import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

import httpx

from app.config import settings

TIMEOUT_SECONDS = 10.0
PAGE_SIZE = 1000
SAMPLE_FILE = Path(__file__).resolve().parent.parent / "samples" / "headwind_devices.json"

# Keys whose values identify the hardware, the SIM or the owner's location.
REDACT_KEYS = {
    "imei", "imei2", "serial", "phone", "phone2", "iccid", "iccid2", "imsi", "imsi2",
    "mac", "deviceId", "publicIp", "lat", "lon", "ssid", "bssid",
}
REDACTED = "<redacted>"


class HeadwindError(RuntimeError):
    """Raised when Headwind is unreachable, rejects the login or returns an error."""


def password_hash(password: str) -> str:
    """Return the password as Headwind's login expects it.

    Headwind's protocol requires the UPPERCASE hex MD5 of the password; a
    lowercase hash is rejected with 401. MD5 is Headwind's choice, not ours,
    and it is not a secure password hash: the lab link is plain HTTP, so treat
    this hash as if it were the password itself.
    """
    return hashlib.md5(password.encode("utf-8")).hexdigest().upper()


def parse_info(info) -> dict:
    """Return a device's `info` as a dict; it may be an object, a JSON string or missing."""
    if isinstance(info, dict):
        return info
    if isinstance(info, str):
        try:
            parsed = json.loads(info)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


class HeadwindClient:
    """Talks to Headwind with a cached JWT (it lasts about 24 hours)."""

    def __init__(
        self,
        base_url: str,
        user: str,
        password: str,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """`transport` is only passed by tests, to replace the network."""
        if not (base_url and user and password):
            raise HeadwindError(
                "Headwind is not configured: set HEADWIND_URL, HEADWIND_USER "
                "and HEADWIND_PASSWORD in backend/.env"
            )
        self._base_url = base_url.rstrip("/")
        self._login_body = {"login": user, "password": password_hash(password)}
        self._token: str | None = None
        self._http = httpx.Client(
            base_url=self._base_url + "/rest", timeout=TIMEOUT_SECONDS, transport=transport
        )

    def _send(self, path: str, body: dict, token: str | None = None) -> httpx.Response:
        """POST one JSON request, turning network failures into a clear HeadwindError."""
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            return self._http.post(path, json=body, headers=headers)
        except httpx.TimeoutException as exc:
            raise HeadwindError(
                f"Headwind at {self._base_url} timed out after {TIMEOUT_SECONDS:.0f}s"
            ) from exc
        except httpx.TransportError as exc:
            raise HeadwindError(f"Cannot reach Headwind at {self._base_url}: {exc}") from exc

    def _login(self) -> str:
        """Log in and cache the JWT that Headwind returns."""
        response = self._send("/public/jwt/login", self._login_body)
        if response.status_code == 401:
            raise HeadwindError("Headwind rejected the user name or password")
        if response.status_code != 200:
            raise HeadwindError(f"Headwind login failed with HTTP {response.status_code}")
        token = response.json().get("id_token")
        if not token:
            raise HeadwindError("Headwind login answered without an id_token")
        self._token = token
        return token

    def _post(self, path: str, body: dict) -> dict:
        """POST with the cached token; log in again once if it is no longer accepted."""
        for attempt in (1, 2):
            token = self._token or self._login()
            response = self._send(path, body, token)
            # An expired token can come back as 401 or 403 depending on Headwind's filter.
            if response.status_code in (401, 403) and attempt == 1:
                self._token = None
                continue
            if response.status_code != 200:
                raise HeadwindError(f"Headwind POST {path} failed with HTTP {response.status_code}")
            return _unwrap(response.json(), path)
        raise AssertionError("unreachable")  # the loop always returns or raises

    def search_devices(self) -> list[dict]:
        """Return every enrolled device as Headwind sends it, with `info` parsed to a dict."""
        data = self._post("/private/devices/search", {"pageSize": PAGE_SIZE, "pageNum": 1})
        devices = (data.get("devices") or {}).get("items") or []
        for device in devices:
            device["info"] = parse_info(device.get("info"))
        return devices


def _unwrap(body: dict, path: str) -> dict:
    """Headwind wraps most answers as {"status": "OK", "data": ...}; return the data."""
    if isinstance(body, dict) and "status" in body:
        if body["status"] != "OK":
            raise HeadwindError(f"Headwind POST {path} answered {body['status']}: {body.get('message')}")
        return body.get("data") or {}
    return body


def redact(value):
    """Return a copy with hardware, SIM and location identifiers replaced by <redacted>.

    Empty values are kept as they are, so the sample still shows which fields exist.
    """
    if isinstance(value, dict):
        return {
            k: (REDACTED if k in REDACT_KEYS and v not in (None, "", []) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def client_from_settings() -> HeadwindClient:
    """Build a client from the values in backend/.env."""
    return HeadwindClient(
        base_url=settings.headwind_url,
        user=settings.headwind_user,
        password=settings.headwind_password.get_secret_value(),
    )


def format_millis(millis) -> str:
    """Show a Headwind epoch-milliseconds time in local time, or 'never'."""
    if not millis:
        return "never"
    return datetime.fromtimestamp(millis / 1000).astimezone().strftime("%Y-%m-%d %H:%M:%S")


def main() -> int:
    """Print each device, or save a redacted sample with --save-sample."""
    try:
        devices = client_from_settings().search_devices()
    except HeadwindError as exc:
        print(f"Headwind error: {exc}", file=sys.stderr)
        return 1

    if "--save-sample" in sys.argv:
        SAMPLE_FILE.parent.mkdir(exist_ok=True)
        SAMPLE_FILE.write_text(json.dumps(redact(devices), indent=2), encoding="utf-8")
        print(f"Saved {len(devices)} redacted device(s) to {SAMPLE_FILE}")
        return 0

    print(f"{len(devices)} device(s)")
    for d in devices:
        print(f"{d.get('number', ''):<16} status {d.get('statusCode') or '-':<8} "
              f"last update {format_millis(d.get('lastUpdate'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
