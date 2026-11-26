"""Which tool fills each slot, chosen by name in backend/.env.

    HOST_SOURCE=wazuh       MOBILE_SOURCE=headwind       NETWORK_SOURCE=none

To add a tool: write an adapter that follows app/sources/base.py, add it to
SOURCES under its slot, and set the slot's variable to its name.
"""

from app.config import settings
from app.sources.base import SLOTS, Source
from app.sources.headwind import HeadwindSource
from app.sources.wazuh import WazuhSource

NONE = "none"  # leave a slot empty

# slot -> {name: adapter class}
SOURCES: dict[str, dict[str, type]] = {
    "host": {"wazuh": WazuhSource},
    "mobile": {"headwind": HeadwindSource},
    "network": {},  # DNS adapters come in a later step
}


class UnknownSource(ValueError):
    """A slot's variable in .env names a tool that has no adapter."""


def chosen() -> dict[str, str]:
    """The tool name configured for each slot, e.g. {"host": "wazuh", ...}."""
    return {
        "host": settings.host_source.strip().lower(),
        "mobile": settings.mobile_source.strip().lower(),
        "network": settings.network_source.strip().lower(),
    }


def build(slot: str, name: str) -> Source | None:
    """Create the adapter for a slot, or None if the slot is left empty."""
    if name == NONE:
        return None
    adapter = SOURCES[slot].get(name)
    if adapter is None:
        choices = ", ".join([*SOURCES[slot], NONE])
        raise UnknownSource(f"{slot.upper()}_SOURCE={name} is not a known {slot} source; choose one of: {choices}")
    return adapter()


_active: list[Source] | None = None  # built once, so each adapter keeps its login token


def active_sources() -> list[Source]:
    """The adapters in use, in slot order (host, mobile, network)."""
    global _active
    if _active is None:
        _active = [s for slot in SLOTS if (s := build(slot, chosen()[slot])) is not None]
    return _active
