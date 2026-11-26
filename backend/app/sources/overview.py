"""What the Customize page shows: for each slot, the tool in use, its status and the options."""

from datetime import datetime, timezone

from app.config import settings
from app.db import connect
from app.sources.base import SLOTS, Source, SourceUnavailable
from app.sources.catalog import SLOT_INFO, Tool, tools_for
from app.sources.registry import SOURCES, active_sources, chosen


def overview(now: datetime | None = None) -> list[dict]:
    """One entry per slot: what it is for, the current tool, whether it answers, and every option."""
    now = now or datetime.now(timezone.utc)
    names = chosen()
    active = {source.slot: source for source in active_sources()}
    conn = connect(settings.database_path)
    try:
        return [
            {
                "slot": slot,
                "title": SLOT_INFO[slot][0],
                "about": SLOT_INFO[slot][1],
                "current": names[slot],
                "status": status(active.get(slot), conn, now),
                "options": [tool_view(tool) for tool in tools_for(slot)],
            }
            for slot in SLOTS
        ]
    finally:
        conn.close()


def status(source: Source | None, conn, now: datetime) -> dict:
    """Whether the slot's tool answers right now, in words."""
    if source is None:
        return {"state": "not-used", "text": "Not used"}
    try:
        count = len(source.devices(conn, now))
    except SourceUnavailable as exc:
        return {"state": "unreachable", "text": str(exc)}
    return {"state": "connected", "text": f"Connected · {count} device{'' if count == 1 else 's'}"}


def tool_view(tool: Tool) -> dict:
    """One catalogue entry for the page. Settings are reported as set or missing, never their values."""
    return {
        "name": tool.name,
        "title": tool.title,
        "licence": tool.licence,
        "licenceNote": tool.licence_note,
        "summary": tool.summary,
        "docs": tool.docs,
        "guide": list(tool.guide),
        "supported": tool.name in SOURCES[tool.slot],
        "env": [{"name": var, "set": is_set(var)} for var in tool.env],
    }


def is_set(variable: str) -> bool:
    """True if a backend/.env setting has a value (the value itself is never returned)."""
    value = getattr(settings, variable.lower(), "")
    if hasattr(value, "get_secret_value"):
        value = value.get_secret_value()
    return bool(str(value).strip())
