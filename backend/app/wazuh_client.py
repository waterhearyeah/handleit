"""Client for the Wazuh Server API (manager, port 55000).

Device/agent information comes from here. Alerts do not: they are read from
the manager's alerts.json in phase 2.

Quick check from the backend folder:  python -m app.wazuh_client
"""

import sys
from dataclasses import dataclass

import httpx

from app.config import settings
from app.tailscale import is_tailscale

MANAGER_AGENT_ID = "000"  # the manager lists itself as agent 000
AGENT_FIELDS = "id,name,ip,status,os.name,os.version,lastKeepAlive"
TIMEOUT_SECONDS = 10.0


class WazuhError(RuntimeError):
    """Raised when Wazuh is unreachable, rejects the login or returns an error."""


@dataclass
class Agent:
    """One enrolled Wazuh agent, as returned by GET /agents."""

    id: str
    name: str
    ip: str
    status: str  # active, disconnected, pending or never_connected
    os_name: str
    os_version: str
    last_keep_alive: str  # ISO timestamp, empty if the agent never connected


class WazuhClient:
    """Talks to the Wazuh Server API with a cached JWT."""

    def __init__(
        self,
        base_url: str,
        user: str,
        password: str,
        verify_ssl: bool = False,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """`transport` is only passed by tests, to replace the network."""
        if not (base_url and user and password):
            raise WazuhError(
                "Wazuh is not configured: set WAZUH_API_URL, WAZUH_API_USER "
                "and WAZUH_API_PASSWORD in backend/.env"
            )
        self._base_url = base_url.rstrip("/")
        self._auth = (user, password)
        self._token: str | None = None
        self._http = httpx.Client(
            base_url=self._base_url,
            verify=verify_ssl,
            timeout=TIMEOUT_SECONDS,
            transport=transport,
        )

    def _send(self, method: str, path: str, **kwargs) -> httpx.Response:
        """Send one request, turning network failures into a clear WazuhError."""
        try:
            return self._http.request(method, path, **kwargs)
        except httpx.TimeoutException as exc:
            raise WazuhError(
                f"Wazuh API at {self._base_url} timed out after {TIMEOUT_SECONDS:.0f}s"
            ) from exc
        except httpx.TransportError as exc:
            raise WazuhError(
                f"Cannot reach Wazuh API at {self._base_url}: {exc}"
            ) from exc

    def _authenticate(self) -> str:
        """Log in with basic auth and cache the JWT that Wazuh returns."""
        response = self._send(
            "POST", "/security/user/authenticate", params={"raw": "true"}, auth=self._auth
        )
        if response.status_code == 401:
            raise WazuhError("Wazuh rejected the API user name or password")
        if response.status_code != 200:
            raise WazuhError(f"Wazuh login failed with HTTP {response.status_code}")
        self._token = response.text.strip()
        return self._token

    def _get(self, path: str, params: dict | None = None) -> dict:
        """GET with the cached token; log in again once if the token expired (401)."""
        for attempt in (1, 2):
            token = self._token or self._authenticate()
            response = self._send(
                "GET", path, params=params, headers={"Authorization": f"Bearer {token}"}
            )
            if response.status_code == 401 and attempt == 1:
                self._token = None
                continue
            if response.status_code != 200:
                raise WazuhError(f"Wazuh GET {path} failed with HTTP {response.status_code}")
            return response.json()
        raise AssertionError("unreachable")  # the loop always returns or raises

    def get_agents(self) -> list[Agent]:
        """Return every enrolled agent except the manager itself (agent 000)."""
        body = self._get("/agents", params={"select": AGENT_FIELDS, "limit": 500})
        agents = []
        for item in body["data"]["affected_items"]:
            if item["id"] == MANAGER_AGENT_ID:
                continue
            os_info = item.get("os", {})
            agents.append(
                Agent(
                    id=item["id"],
                    name=item.get("name", ""),
                    ip=item.get("ip", ""),
                    status=item.get("status", ""),
                    os_name=os_info.get("name", ""),
                    os_version=os_info.get("version", ""),
                    last_keep_alive=item.get("lastKeepAlive", ""),
                )
            )
        return agents

    def get_tailscale_ip(self, agent: Agent) -> str:
        """Return the agent's Tailscale address from its inventory (syscollector netaddr), or ''.

        The lab's devices reach each other over Tailscale, so this is the address
        to show; Wazuh's own `ip` is whichever address the agent registered from.
        """
        addresses = self._get(f"/syscollector/{agent.id}/netaddr", params={"limit": 500})
        return next((item["address"] for item in addresses["data"]["affected_items"]
                     if is_tailscale(item.get("address"))), "")

    def get_mac(self, agent: Agent) -> str:
        """Return the MAC of the network adapter that holds the agent's IP, or ''.

        Uses the agent's inventory (syscollector): netaddr maps the IP to an
        adapter name, netiface maps that adapter name to its MAC.
        """
        addresses = self._get(f"/syscollector/{agent.id}/netaddr", params={"limit": 500})
        adapter = next(
            (a.get("iface") for a in addresses["data"]["affected_items"]
             if a.get("address") == agent.ip),
            None,
        )
        if adapter is None:
            return ""
        interfaces = self._get(f"/syscollector/{agent.id}/netiface", params={"limit": 500})
        for item in interfaces["data"]["affected_items"]:
            if item.get("name") == adapter:
                return (item.get("mac") or "").upper()
        return ""


def client_from_settings() -> WazuhClient:
    """Build a client from the values in backend/.env."""
    return WazuhClient(
        base_url=settings.wazuh_api_url,
        user=settings.wazuh_api_user,
        password=settings.wazuh_api_password.get_secret_value(),
        verify_ssl=settings.wazuh_verify_ssl,
    )


def main() -> int:
    """Print the agent list, or the reason Wazuh could not be queried."""
    try:
        agents = client_from_settings().get_agents()
    except WazuhError as exc:
        print(f"Wazuh error: {exc}", file=sys.stderr)
        return 1
    print(f"{len(agents)} agent(s)")
    for a in agents:
        print(f"{a.id}  {a.name:<20} {a.ip:<15} {a.status:<13} "
              f"{a.os_name} {a.os_version}  last seen {a.last_keep_alive}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
