"""Which tool fills each slot.

The default comes from backend/.env:

    HOST_SOURCE=wazuh       MOBILE_SOURCE=headwind       NETWORK_SOURCE=none

A choice saved on the Customize page (table `source_choices`) overrides it.
Only tools with an adapter can be chosen; "none" leaves a slot empty.

To add a tool: write an adapter that follows app/sources/base.py, add it to
SOURCES under its slot, and list it in app/sources/catalog.py.
"""

from datetime import datetime, timezone

from app.config import settings
from app.db import connect
from app.sources.adguard import AdGuardSource
from app.sources.base import SLOTS, Source
from app.sources.headwind import HeadwindSource
from app.sources.pihole import PiholeSource
from app.sources.wazuh import WazuhSource

NONE = "none"  # leave a slot empty

# slot -> {name: adapter class}
SOURCES: dict[str, dict[str, type]] = {
    "host": {"wazuh": WazuhSource},
    "mobile": {"headwind": HeadwindSource},
    "network": {"adguard": AdGuardSource, "pihole": PiholeSource},
}


class UnknownSource(ValueError):
    """A slot is set to a tool that has no adapter, or the slot does not exist."""


def chosen() -> dict[str, str]:
    """The tool name for each slot: the Customize page's choice if saved, else .env."""
    names = {slot: getattr(settings, f"{slot}_source").strip().lower() for slot in SLOTS}
    conn = connect(settings.database_path)
    try:
        for row in conn.execute("SELECT slot, name FROM source_choices"):
            names[row["slot"]] = row["name"]
    finally:
        conn.close()
    return names


def build(slot: str, name: str) -> Source | None:
    """Create the adapter for a slot, or None if the slot is left empty."""
    if name == NONE:
        return None
    adapter = SOURCES[slot].get(name)
    if adapter is None:
        choices = ", ".join([*SOURCES[slot], NONE])
        raise UnknownSource(f"{slot.upper()}_SOURCE={name} is not a known {slot} source; choose one of: {choices}")
    return adapter()


def save_choice(slot: str, name: str) -> None:
    """Save the Customize page's choice for a slot and use it from now on."""
    if slot not in SLOTS:
        raise UnknownSource(f"There is no {slot!r} slot; the slots are {', '.join(SLOTS)}")
    if name != NONE and name not in SOURCES[slot]:
        raise UnknownSource(f"{name} has no adapter yet, so handleit cannot use it for the {slot} slot")
    conn = connect(settings.database_path)
    try:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO source_choices (slot, name, chosen_at) VALUES (?, ?, ?)",
                (slot, name, datetime.now(timezone.utc).isoformat()),
            )
    finally:
        conn.close()
    reset()


_active: list[Source] | None = None  # built once, so each adapter keeps its login token


def active_sources() -> list[Source]:
    """The adapters in use, in slot order (host, mobile, network)."""
    global _active
    if _active is None:
        names = chosen()
        _active = [s for slot in SLOTS if (s := build(slot, names[slot])) is not None]
    return _active


def reset() -> None:
    """Forget the built adapters, so the next active_sources() uses the current choices."""
    global _active
    _active = None
