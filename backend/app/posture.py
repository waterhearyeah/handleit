"""Turn Headwind device posture into posture events by comparing snapshots.

Headwind reports what a device looks like now, not what happened. Each poll
we reduce a device to a small snapshot, compare it with the previous one and
emit one event per difference.

Rule ids and levels are fixed in RULES below and never decided by AI.
Package names and versions come from the device, so they are untrusted: they
are capped in length and used only as data, never inside an instruction.
"""

from datetime import datetime, timedelta, timezone

from app.severity import severity_from_level

MAX_TEXT = 200  # cap for any device-supplied string
OS_PSEUDO_PACKAGE = "android"  # Headwind lists the OS as an "app"; tracked as android_version

# event type -> (rule_id, level, summary template). The one place severity is set.
RULES = {
    "app_installed":           ("100101", 5, "New app installed: {package}"),
    "app_installed_malicious": ("100150", 12, "Malicious app installed: {package}"),
    "app_removed":             ("100102", 3, "App removed: {package}"),
    "app_updated":             ("100103", 3, "App updated: {package} {old} → {new}"),
    "os_version_changed":      ("100110", 5, "Android version changed: {old} → {new}"),
    "device_offline":          ("100130", 7, "Device has not synced for over {minutes} minutes"),
    "device_online":           ("100131", 3, "Device is syncing again"),
}

# Package names of known Android RATs / pentest payloads. A newly-installed
# package here is treated as a compromise, not a routine install, so it is
# raised at level 12 (high) by app_installed_malicious instead of level 5.
MALICIOUS_PACKAGES = {
    "com.metasploit.stage",      # msfvenom android/meterpreter (default package)
    "ahmyth.mine.king.ahmyth",   # AhMyth RAT (default package)
    # Add others you test with (SpyNote, AndroRAT, DroidJack, ...). Their
    # package names vary by build, so confirm each from Headwind's app list.
}


def cap(value) -> str | None:
    """Return a device-supplied value as text of at most MAX_TEXT characters, or None."""
    if value is None:
        return None
    return str(value)[:MAX_TEXT]


def snapshot(device: dict, now: datetime, offline_minutes: int) -> dict:
    """Reduce one Headwind device (with `info` already parsed) to the fields we compare.

    `apps` is None when the device sent no usable app list, so a missing or
    malformed `info` never looks like every app being removed.
    """
    info = device.get("info") if isinstance(device.get("info"), dict) else {}
    raw_apps = info.get("applications")
    apps = None
    if isinstance(raw_apps, list):
        apps = {
            cap(a["pkg"]): cap(a.get("version"))
            for a in raw_apps
            if isinstance(a, dict) and isinstance(a.get("pkg"), str)
            and a["pkg"] != OS_PSEUDO_PACKAGE
        }

    millis = device.get("lastUpdate")
    last_update = (
        datetime.fromtimestamp(millis / 1000, timezone.utc) if isinstance(millis, (int, float)) else None
    )
    online = last_update is not None and now - last_update <= timedelta(minutes=offline_minutes)
    return {
        "apps": apps,
        "android_version": cap(device.get("androidVersion") or info.get("androidVersion")),
        "last_update": last_update.isoformat() if last_update else None,
        "online": online,
    }


def diff(old: dict | None, new: dict, offline_minutes: int) -> list[dict]:
    """Compare two snapshots of one device and return the events between them.

    The first snapshot (old is None) is a baseline and gives no events.
    """
    if old is None:
        return []
    events = []

    old_apps, new_apps = old.get("apps"), new.get("apps")
    if old_apps is not None and new_apps is not None:
        for pkg in sorted(new_apps.keys() - old_apps.keys()):
            kind = "app_installed_malicious" if pkg in MALICIOUS_PACKAGES else "app_installed"
            events.append(event(kind, package=pkg, version=new_apps[pkg]))
        for pkg in sorted(old_apps.keys() - new_apps.keys()):
            events.append(event("app_removed", package=pkg, version=old_apps[pkg]))
        for pkg in sorted(old_apps.keys() & new_apps.keys()):
            if old_apps[pkg] != new_apps[pkg]:
                events.append(event("app_updated", package=pkg, old=old_apps[pkg], new=new_apps[pkg]))

    old_os, new_os = old.get("android_version"), new.get("android_version")
    if old_os and new_os and old_os != new_os:
        events.append(event("os_version_changed", old=old_os, new=new_os))

    if old.get("online") and not new["online"]:
        events.append(event("device_offline", minutes=offline_minutes, last_update=new["last_update"]))
    elif not old.get("online") and new["online"]:
        events.append(event("device_online", last_update=new["last_update"]))
    return events


def event(event_type: str, **details) -> dict:
    """Build one event from the fixed rule table; `details` fill the summary template."""
    rule_id, level, template = RULES[event_type]
    return {
        "event_type": event_type,
        "rule_id": rule_id,
        "level": level,
        "severity": severity_from_level(level),
        "summary": template.format(**details),
        "details": details,
    }
