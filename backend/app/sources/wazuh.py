"""Wazuh adapter for the host slot.

Devices come from the Wazuh Server API (agents, and each agent's MAC from its
inventory). Events are Wazuh alerts, read from the manager's alerts.json by
app/ingester.py into the `alerts` table; severity is Wazuh's own rule.level.
"""

import sqlite3
from datetime import datetime

from app import wazuh_client
from app.config import settings
from app.devices import alert_counts, last_seen, split_alerts
from app.ingester import ingest_once
from app.sources.base import SourceUnavailable, map_position
from app.wazuh_client import Agent, WazuhClient, WazuhError


class WazuhSource:
    """Windows computers monitored by Wazuh agents."""

    name = "wazuh"
    slot = "host"
    title = "Wazuh"
    label = "Wazuh agent"
    id_prefix = "agent-"
    poll_seconds = None  # alerts are collected by `python -m app.ingester`, not by the API

    def __init__(self, client: WazuhClient | None = None, alerts_path: str | None = None) -> None:
        """Tests pass a client and a file; normally both come from backend/.env."""
        self._client = client
        self._alerts_path = alerts_path
        self._macs: dict[str, str] = {}  # agent id -> MAC; a MAC does not change
        self._tailscale: dict[str, str] = {}  # agent id -> Tailscale address

    def _api(self) -> WazuhClient:
        if self._client is None:
            try:
                self._client = wazuh_client.client_from_settings()
            except WazuhError as exc:
                raise SourceUnavailable(str(exc)) from exc
        return self._client

    def devices(self, conn: sqlite3.Connection, now: datetime) -> list[dict]:
        """One device per Wazuh agent, with its open alerts from the last 24 hours."""
        try:
            agents = self._api().get_agents()
        except WazuhError as exc:
            raise SourceUnavailable(str(exc)) from exc
        devices = []
        for index, agent in enumerate(agents):
            alerts, hidden = split_alerts(conn, agent.id, now)
            devices.append(windows_device(agent, index, self._mac_for(agent), alerts, now, hidden,
                                          ip=self._tailscale_for(agent)))
        return devices

    def collect(self, conn: sqlite3.Connection, now: datetime) -> int:
        """Ingest new alerts from alerts.json (what `python -m app.ingester` does)."""
        path = self._alerts_path or settings.wazuh_alerts_path
        if not path:
            raise SourceUnavailable("Set WAZUH_ALERTS_PATH in backend/.env")
        try:
            return ingest_once(conn, path)
        except OSError as exc:
            raise SourceUnavailable(f"Cannot read the Wazuh alerts file: {exc}") from exc

    def _tailscale_for(self, agent: Agent) -> str:
        """Look up an agent's Tailscale address once and remember it; '' if it has none (yet)."""
        if agent.id not in self._tailscale:
            try:
                address = self._api().get_tailscale_ip(agent)
            except WazuhError:
                return ""  # inventory unavailable: show Wazuh's registered address
            if not address:
                return ""  # not cached: Tailscale may be installed later
            self._tailscale[agent.id] = address
        return self._tailscale[agent.id]

    def _mac_for(self, agent: Agent) -> str:
        """Look up an agent's MAC once and remember it; '' if the inventory lacks it."""
        if agent.id not in self._macs:
            try:
                mac = self._api().get_mac(agent)
            except WazuhError:
                return ""  # inventory unavailable: the device still shows, without a MAC
            if not mac:
                return ""
            self._macs[agent.id] = mac
        return self._macs[agent.id]


def windows_device(agent: Agent, index: int, mac: str, alerts: list[dict], now: datetime,
                   hidden: int = 0, ip: str = "") -> dict:
    """Turn one Wazuh agent and its open alerts into a frontend `Device`.

    `ip` is the agent's Tailscale address if it has one; otherwise Wazuh's registered address is shown.
    """
    return {
        "id": f"{WazuhSource.id_prefix}{agent.id}",
        "name": agent.name,
        "kind": "laptop",  # Wazuh does not report the form factor
        "os": agent.os_name,
        "ip": ip or agent.ip or None,
        "mac": mac or None,
        "status": "online" if agent.status == "active" else "offline",
        "source": WazuhSource.label,
        "agentId": agent.id,
        "lastSeen": last_seen(agent.last_keep_alive, now),
        "position": map_position(WazuhSource.slot, index),
        "alerts": alerts,
        "alertCounts": alert_counts(alerts),
        "hiddenCount": hidden,
        "mock": False,
    }
