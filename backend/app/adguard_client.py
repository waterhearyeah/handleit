"""Read-only client for AdGuard Home (the network slot's DNS server).

Only GET requests are made: status, the query log, the client list and the
blocklists. Nothing here changes AdGuard's settings.

Quick checks from the backend folder:
    python -m app.adguard_client                 status, clients and a summary of recent queries
    python -m app.adguard_client --save-sample   write samples/adguard_querylog.json, redacted
"""

import json
import sys
from collections import Counter
from pathlib import Path

import httpx

from app.config import settings

TIMEOUT_SECONDS = 10.0
SAMPLE_FILE = Path(__file__).resolve().parent.parent / "samples" / "adguard_querylog.json"


class AdGuardError(RuntimeError):
    """Raised when AdGuard is unreachable, rejects the login or returns an error."""


class AdGuardClient:
    """Talks to AdGuard Home's /control API with HTTP basic auth."""

    def __init__(self, base_url: str, user: str, password: str,
                 transport: httpx.BaseTransport | None = None) -> None:
        """`transport` is only passed by tests, to replace the network."""
        if not (base_url and user and password):
            raise AdGuardError(
                "AdGuard is not configured: set ADGUARD_URL, ADGUARD_USER and ADGUARD_PASSWORD in backend/.env"
            )
        self._base_url = base_url.rstrip("/")
        self._http = httpx.Client(base_url=self._base_url, auth=(user, password),
                                  timeout=TIMEOUT_SECONDS, transport=transport)

    def _get(self, path: str, params: dict | None = None) -> dict:
        try:
            response = self._http.get(path, params=params)
        except httpx.TimeoutException as exc:
            raise AdGuardError(f"AdGuard at {self._base_url} timed out after {TIMEOUT_SECONDS:.0f}s") from exc
        except httpx.TransportError as exc:
            raise AdGuardError(f"Cannot reach AdGuard at {self._base_url}: {exc}") from exc
        if response.status_code in (401, 403):
            raise AdGuardError("AdGuard rejected the user name or password")
        if response.status_code != 200:
            raise AdGuardError(f"AdGuard GET {path} failed with HTTP {response.status_code}")
        return response.json()

    def status(self) -> dict:
        """Version and whether DNS protection is running."""
        return self._get("/control/status")

    def query_log(self, limit: int = 500, older_than: str | None = None) -> dict:
        """Newest queries first: {"data": [...], "oldest": "<time>"}; page back with older_than."""
        params = {"limit": limit}
        if older_than:
            params["older_than"] = older_than
        return self._get("/control/querylog", params)

    def clients(self) -> dict:
        """Named (persistent) clients and automatically found ones."""
        return self._get("/control/clients")

    def filter_lists(self) -> dict:
        """The blocklists, with their ids and names."""
        return self._get("/control/filtering/status")


def client_from_settings() -> AdGuardClient:
    """Build a client from the values in backend/.env."""
    return AdGuardClient(settings.adguard_url, settings.adguard_user,
                         settings.adguard_password.get_secret_value())


# ---- Redacted sample (a query log is browsing history) ----

class Redactor:
    """Replaces domains, addresses and rule text with stable placeholders, keeping the shape."""

    DOMAIN_KEYS = {"name", "unicode_name", "host", "text", "value", "cname", "domain"}
    ADDRESS_KEYS = {"client", "ip", "ids", "ip_addrs", "original_answer", "answer", "upstream",
                    "disallowed_rule"}
    DROP_KEYS = {"whois", "whois_info"}  # can name the internet provider and location

    def __init__(self) -> None:
        self.seen: dict[str, str] = {}

    def _placeholder(self, value: str, kind: str) -> str:
        if value not in self.seen:
            self.seen[value] = f"<{kind}-{sum(1 for v in self.seen.values() if v.startswith('<' + kind)) + 1}>"
        return self.seen[value]

    def redact(self, value, key: str = ""):
        if isinstance(value, dict):
            return {k: self.redact(v, k) for k, v in value.items() if k not in self.DROP_KEYS}
        if isinstance(value, list):
            return [self.redact(v, key) for v in value]
        if isinstance(value, str) and value:
            if key in self.ADDRESS_KEYS:
                return self._placeholder(value, "address")
            if key in self.DOMAIN_KEYS:
                return self._placeholder(value, "domain")
        return value


def main() -> int:
    """Print a summary, or save a redacted sample with --save-sample."""
    try:
        client = client_from_settings()
        status = client.status()
        log = client.query_log(limit=200)
        clients = client.clients()
        lists = client.filter_lists()
    except AdGuardError as exc:
        print(f"AdGuard error: {exc}", file=sys.stderr)
        return 1

    if "--save-sample" in sys.argv:
        redactor = Redactor()
        sample = {
            "status": {k: status.get(k) for k in ("version", "running", "protection_enabled", "dns_port")},
            "querylog_first_20": redactor.redact(log.get("data", [])[:20]),
            "querylog_oldest": log.get("oldest"),
            "clients": redactor.redact(clients),
            "filter_lists": [{k: f.get(k) for k in ("id", "name", "enabled", "rules_count")}
                             for f in lists.get("filters") or []],
        }
        SAMPLE_FILE.parent.mkdir(exist_ok=True)
        SAMPLE_FILE.write_text(json.dumps(sample, indent=2), encoding="utf-8")
        print(f"Saved a redacted sample to {SAMPLE_FILE}")
        return 0

    entries = log.get("data", [])
    names = Counter((e.get("client_info") or {}).get("name") or "(no name)" for e in entries)
    reasons = Counter(e.get("reason") for e in entries)
    print(f"AdGuard {status.get('version')}, protection {'on' if status.get('protection_enabled') else 'off'}")
    print(f"Named clients: {[c.get('name') for c in clients.get('clients') or []]}")
    print(f"Last {len(entries)} queries by client: {dict(names)}")
    print(f"By result: {dict(reasons)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
