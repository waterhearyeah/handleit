"""The contract every monitoring source follows.

handleit has three slots, named by role rather than by product:

- host:    security on computers (Wazuh today)
- mobile:  management of phones (Headwind MDM today)
- network: what crosses the network, e.g. DNS (added in a later step)

A source is an adapter that connects one tool to one slot. The rest of the
app (severity rules, AI explanations, reviews, the UI) talks only to this
contract, so swapping a tool means writing one adapter and changing one line
in .env.

Rules every adapter keeps:
- Read-only: it only reads from the tool, never changes the tool or devices.
- Severity: every event it stores has a level 0-15 from fixed rules (the
  tool's own rule level, or a fixed table in code), never from the AI.
- Untrusted text: names and messages from devices are stored as data only.
- Unreachable tool: raise SourceUnavailable; the app then leaves this source's
  devices out and keeps showing the others.
"""

import sqlite3
from datetime import datetime
from typing import Protocol

SLOTS = ("host", "mobile", "network")

# Where each slot's devices sit on the home map (% of the map area), in list order.
MAP_POSITIONS = {
    "host": [(22, 25), (78, 25), (50, 14), (8, 50), (92, 50)],
    "mobile": [(22, 76), (78, 76), (8, 88), (92, 88)],
    "network": [(92, 50), (8, 50), (50, 14), (8, 90), (92, 90)],  # sides first: clear of the house label
}


class SourceUnavailable(RuntimeError):
    """The tool could not be reached or is not configured; the message says why."""


class Source(Protocol):
    """One tool plugged into one slot."""

    name: str  # registry key and .env value, e.g. "wazuh"
    slot: str  # "host", "mobile" or "network"
    title: str  # short name for messages, e.g. "Wazuh"
    label: str  # Device.source shown in the UI, e.g. "Wazuh agent"
    id_prefix: str  # start of this source's device ids, e.g. "agent-"
    poll_seconds: int | None  # how often the API calls collect(); None if collected elsewhere

    def devices(self, conn: sqlite3.Connection, now: datetime) -> list[dict]:
        """Every device the tool knows, as frontend `Device` dicts. Raises SourceUnavailable."""
        ...

    def collect(self, conn: sqlite3.Connection, now: datetime) -> int:
        """Store the tool's new events in the slot's table; return how many. Raises SourceUnavailable."""
        ...


def map_position(slot: str, index: int) -> dict[str, int]:
    """The map position for the index-th device of a slot."""
    positions = MAP_POSITIONS[slot]
    x, y = positions[index % len(positions)]
    return {"x": x, "y": y}
