"""Headwind MDM adapter for the mobile slot.

Devices come from Headwind's device search (read-only). Events are posture
changes: every poll, each phone is reduced to a snapshot and compared with the
previous one (app/posture.py, app/headwind_poller.py) into `posture_events`;
severity comes from the fixed table in app/posture.py.
"""

import sqlite3
from datetime import datetime, timedelta

from app import headwind_client
from app.config import settings
from app.devices import ALERT_WINDOW, last_seen, millis_to_datetime, posture_severity_counts, split_posture
from app.headwind_client import HeadwindClient, HeadwindError
from app.headwind_poller import poll_once
from app.posture import cap
from app.sources.base import SourceUnavailable, map_position


class HeadwindSource:
    """Android phones enrolled in Headwind MDM."""

    name = "headwind"
    slot = "mobile"
    title = "Headwind"
    label = "Headwind MDM"
    id_prefix = "hw-"

    def __init__(self, client: HeadwindClient | None = None) -> None:
        """Tests pass a client; normally it comes from backend/.env."""
        self._client = client
        self.poll_seconds = settings.headwind_poll_seconds

    def _api(self) -> HeadwindClient:
        if self._client is None:
            try:
                self._client = headwind_client.client_from_settings()
            except HeadwindError as exc:
                raise SourceUnavailable(str(exc)) from exc
        return self._client

    def devices(self, conn: sqlite3.Connection, now: datetime) -> list[dict]:
        """One device per Headwind device, with posture event counts for 24 hours."""
        try:
            raw_devices = self._api().search_devices()
        except HeadwindError as exc:
            raise SourceUnavailable(str(exc)) from exc
        phones = []
        for index, device in enumerate(raw_devices):
            number = device.get("number")
            if isinstance(number, str) and number:
                events, hidden = split_posture(conn, number, now, since=now - ALERT_WINDOW)
                phones.append(headwind_device(device, index, posture_severity_counts(events), now, hidden))
        return phones

    def collect(self, conn: sqlite3.Connection, now: datetime) -> int:
        """Snapshot every phone and store posture events for what changed."""
        try:
            return poll_once(conn, self._api(), now, settings.headwind_offline_minutes)
        except HeadwindError as exc:
            raise SourceUnavailable(str(exc)) from exc


def headwind_device(device: dict, index: int, counts: dict[str, int], now: datetime,
                    hidden: int = 0) -> dict:
    """Turn one Headwind device into a frontend `Device`.

    Headwind sends no LAN IP or MAC, so both are None. Its posture changes are
    served by /api/devices/{id}/posture, so `alerts` stays empty.
    """
    info = device.get("info") if isinstance(device.get("info"), dict) else {}
    android = cap(device.get("androidVersion") or info.get("androidVersion"))
    last_update = millis_to_datetime(device.get("lastUpdate"))
    online = last_update is not None and (
        now - last_update <= timedelta(minutes=settings.headwind_offline_minutes)
    )
    return {
        "id": HeadwindSource.id_prefix + device["number"],
        "name": cap(device.get("description")) or device["number"],
        "kind": "phone",
        "os": f"Android {android}" if android else None,
        "ip": None,
        "mac": None,
        "status": "online" if online else "offline",
        "source": HeadwindSource.label,
        "lastSeen": last_seen(last_update.isoformat() if last_update else "", now),
        "position": map_position(HeadwindSource.slot, index),
        "alerts": [],
        "alertCounts": counts,
        "hiddenCount": hidden,
        "mock": False,
    }
