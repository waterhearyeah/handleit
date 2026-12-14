"""Read-only client for Pi-hole v6 (the other network-slot DNS server).

Pi-hole's API uses sessions: `with client:` logs in (POST /api/auth) and logs
out at the end (DELETE /api/auth). Everything in between is a GET request:
the query log, the clients, the blocklists and which lists hold a domain. Nothing here changes Pi-hole's
settings. Pi-hole allows only a few sessions at once (16 by default), so
every poll logs out instead of leaving its session open.

Quick checks from the backend folder:
    python -m app.pihole_client                 clients and a summary of recent queries
    python -m app.pihole_client --save-sample   write samples/pihole_queries.json, redacted
"""

import json
import sys
import threading
from collections import Counter
from pathlib import Path
from urllib.parse import quote

import httpx

from app.config import settings
from app.redact import Redactor

TIMEOUT_SECONDS = 10.0
SAMPLE_FILE = Path(__file__).resolve().parent.parent / "samples" / "pihole_queries.json"


class PiholeError(RuntimeError):
    """Raised when Pi-hole is unreachable, rejects the password or returns an error."""


class PiholeClient:
    """Talks to Pi-hole's /api with a session id in the X-FTL-SID header."""

    def __init__(self, base_url: str, password: str, transport: httpx.BaseTransport | None = None) -> None:
        """`transport` is only passed by tests, to replace the network."""
        if not (base_url and password):
            raise PiholeError("Pi-hole is not configured: set PIHOLE_URL and PIHOLE_PASSWORD in backend/.env")
        # The admin page's address (…/admin) also works: the API is at /api beside it.
        self._base_url = base_url.rstrip("/").removesuffix("/admin")
        self._password = password
        self._http = httpx.Client(base_url=self._base_url, timeout=TIMEOUT_SECONDS, transport=transport)
        self._sid: str | None = None
        self._lock = threading.Lock()

    def _send(self, method: str, path: str, **kwargs) -> httpx.Response:
        try:
            return self._http.request(method, path, **kwargs)
        except httpx.TimeoutException as exc:
            raise PiholeError(f"Pi-hole at {self._base_url} timed out after {TIMEOUT_SECONDS:.0f}s") from exc
        except httpx.TransportError as exc:
            raise PiholeError(f"Cannot reach Pi-hole at {self._base_url}: {exc}") from exc

    def __enter__(self) -> "PiholeClient":
        """Log in; the session id is kept in memory only, never logged.

        One session at a time: the poller and a page request take turns (the lock),
        so one never logs out the other's session.
        """
        self._lock.acquire()
        try:
            self._sid = self._login()
        except BaseException:
            self._lock.release()
            raise
        return self

    def __exit__(self, *exc_info) -> None:
        """Log out, so the session does not keep one of Pi-hole's few session places."""
        try:
            if self._sid:
                self._send("DELETE", "/api/auth", headers={"X-FTL-SID": self._sid})
        except PiholeError:
            pass  # Pi-hole ends the session on its own after 30 minutes
        finally:
            self._sid = None
            self._lock.release()

    def _login(self) -> str | None:
        response = self._send("POST", "/api/auth", json={"password": self._password})
        if response.status_code == 401:
            raise PiholeError("Pi-hole rejected the password")
        if response.status_code != 200:
            raise PiholeError(f"Pi-hole login failed with HTTP {response.status_code}")
        session = response.json().get("session") or {}
        if not session.get("valid"):
            raise PiholeError("Pi-hole rejected the password")
        return session.get("sid")

    def _get(self, path: str, params: dict | None = None) -> dict:
        headers = {"X-FTL-SID": self._sid} if self._sid else {}
        response = self._send("GET", path, params=params, headers=headers)
        if response.status_code in (401, 403):
            raise PiholeError("Pi-hole refused the request: not logged in")
        if response.status_code != 200:
            raise PiholeError(f"Pi-hole GET {path} failed with HTTP {response.status_code}")
        return response.json()

    def queries(self, since: int | None = None, length: int = 500, start: int = 0,
                cursor: int | None = None) -> dict:
        """Newest queries first: {"queries": [...], "cursor": <newest id>}.

        `since` keeps queries from that Unix time on; `start` pages back. Passing
        the first page's `cursor` keeps later pages in place while new queries arrive.
        """
        params = {"length": length, "start": start}
        if since is not None:
            params["from"] = since
        if cursor is not None:
            params["cursor"] = cursor
        return self._get("/api/queries", params)

    def clients(self) -> dict:
        """The clients set up under Group Management > Clients, with their comments."""
        return self._get("/api/clients")

    def lists(self) -> dict:
        """The block and allow lists, with their ids and addresses."""
        return self._get("/api/lists")

    def lists_with(self, domain: str) -> dict:
        """Every list holding exactly this domain: {"search": {"gravity": [{"id", "type", "enabled", ...}]}}.

        The domain comes from the network, so it is escaped before it goes into the path.
        """
        return self._get(f"/api/search/{quote(domain, safe='')}", {"partial": "false"})


def client_from_settings() -> PiholeClient:
    """Build a client from the values in backend/.env."""
    return PiholeClient(settings.pihole_url, settings.pihole_password.get_secret_value())


def main() -> int:
    """Print a summary, or save a redacted sample with --save-sample."""
    try:
        with client_from_settings() as client:
            body = client.queries(length=200)
            clients = client.clients()
            lists = client.lists()
    except PiholeError as exc:
        print(f"Pi-hole error: {exc}", file=sys.stderr)
        return 1

    queries = body.get("queries") or []
    if "--save-sample" in sys.argv:
        redactor = Redactor()  # one redactor: a client keeps the same placeholder everywhere
        sample = {
            "queries_first_20": redactor.redact(queries[:20]),
            "paging": {k: body.get(k) for k in ("cursor", "recordsTotal", "recordsFiltered")},
            "clients": redactor.redact(clients.get("clients") or []),
            "lists": [{k: item.get(k) for k in ("id", "type", "address", "enabled", "number", "status")}
                      for item in lists.get("lists") or []],
        }
        SAMPLE_FILE.parent.mkdir(exist_ok=True)
        SAMPLE_FILE.write_text(json.dumps(sample, indent=2), encoding="utf-8")
        print(f"Saved a redacted sample to {SAMPLE_FILE}")
        return 0

    by_client = Counter((q.get("client") or {}).get("ip") for q in queries)
    by_status = Counter(q.get("status") for q in queries)
    print(f"Clients with a comment: {[c.get('comment') for c in clients.get('clients') or []]}")
    print(f"Last {len(queries)} queries by client: {dict(by_client)}")
    print(f"By status: {dict(by_status)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
