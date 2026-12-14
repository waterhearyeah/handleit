"""The Mitigation page: high-severity alerts, and a step-by-step plan for each.

What counts, from every source, so every device follows the same rules:
- Wazuh alerts at high severity (rule.level 12 or more), grouped like
  explanations and reviews (app/alert_groups.py): one item per device and
  rule, or per device and vulnerable package.
- Headwind posture events and DNS events at high severity (level 12 or more,
  fixed in app/posture.py and app/dns.py RULES): one item per event, as they
  are reviewed one at a time.
Items come newest first.
What the page shows, and what raises the alarm (the red glow on the Mitigation
link and the red arrows on the map), depends on the user's review:
- Not reviewed: shown with the alarm on, while its newest high alert is under
  7 days old. A new high alert after a review (for a package, a new high CVE,
  not a re-reported one) makes the item unreviewed again.
- "Looks fine, hide it": not shown here; it is on the Reviewed page.
- "Keep watching": shown without the alarm, for 30 days after the user last
  acted on it (the review, or a ticked step).
- "I'm worried": shown with the alarm on until every step of its checklist is
  ticked; after that, like "Keep watching".

The plan (playbook) is fixed, never written by the AI:
- Steps come from the alert's MITRE ATT&CK tactics (Wazuh adds them to many
  rules), or from the rule when the alert has no MITRE data.
- Every step names its source: a MITRE ATT&CK mitigation, NIST SP 800-61
  (incident handling: contain, check, recover) or the Wazuh documentation.
- Steps are ordered by stage: contain (stop it spreading), check (find out
  whether it is real), recover (fix it and stop it happening again).
"""

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.alert_groups import group_title, is_package_group, newest_news, package_summary
from app.devices import local_time
from app.explain import wazuh_time
from app.reviews import review_state

HIGH_LEVEL = 12  # rule.level of a high alert (app/severity.py)
WINDOW = timedelta(days=7)  # an unreviewed high alert is shown this long after it last appeared
KEEP_REVIEWED = timedelta(days=30)  # a watched (or finished) item is shown this long after the last action
TIMELINE_SPAN = timedelta(hours=1)  # related activity before and after the newest high alert
TIMELINE_LIMIT = 30
STAGES = ("contain", "check", "recover")

NIST = ("NIST SP 800-61 (incident handling)", "https://csrc.nist.gov/pubs/sp/800/61/r2/final")


def _attack(mitigation_id: str, name: str) -> tuple[str, str]:
    return f"MITRE ATT&CK {mitigation_id} {name}", f"https://attack.mitre.org/mitigations/{mitigation_id}/"


@dataclass(frozen=True)
class Step:
    stage: str  # contain, check or recover
    text: str
    source: str
    url: str | None


STEPS: dict[str, Step] = {
    # ---- Contain: stop it spreading ----
    "disconnect": Step("contain", "If anything about this device seems wrong, disconnect it from Wi-Fi until "
                       "it has been checked.", *NIST),
    "passwords": Step("contain", "From a different device you trust, change the passwords of the accounts "
                      "used on this device.", *_attack("M1027", "Password Policies")),
    # ---- Check: find out whether it is real ----
    "full_scan": Step("check", "Run a full virus scan (Windows Security > Virus & threat protection > "
                      "Full scan).", *_attack("M1049", "Antivirus/Antimalware")),
    "check_accounts": Step("check", "Look for user accounts you do not recognise in Settings > Accounts, and "
                           "remove them.", *_attack("M1018", "User Account Management")),
    "check_admins": Step("check", "Check which accounts are administrators (Settings > Accounts > Other "
                         "users); only people you trust should be.", *_attack("M1026", "Privileged Account Management")),
    "check_startup": Step("check", "Look for programs you do not recognise in Task Manager > Startup apps "
                          "and in Settings > Apps, and remove them.", *_attack("M1047", "Audit")),
    "check_protection": Step("check", "Open Windows Security and check that virus protection and the "
                             "firewall are both on.", *_attack("M1047", "Audit")),
    "check_agent": Step("check", "Check that this device is not overloaded or looping on one task; the "
                        "monitoring agent can only send events so fast.",
                        "Wazuh documentation: agent anti-flooding", None),
    # ---- Recover: fix it and stop it happening again ----
    "update": Step("recover", "Update the software named in the alert, and Windows itself, to the latest "
                   "version.", *_attack("M1051", "Update Software")),
    "remove_unused": Step("recover", "Uninstall the program named in the alert if you do not need it.",
                          *_attack("M1042", "Disable or Remove Feature or Program")),
    "mfa": Step("recover", "Turn on two-step sign-in (a code or app) for your important accounts.",
                *_attack("M1032", "Multi-factor Authentication")),
    "backup": Step("recover", "Make sure your important files are backed up to a drive or cloud the device "
                   "cannot overwrite.", *_attack("M1053", "Data Backup")),
    "dns_filter": Step("recover", "Keep your DNS filter on for this device, so known dangerous sites stay "
                       "blocked.", *_attack("M1037", "Filter Network Traffic")),
    # ---- Android phones (Headwind posture events) ----
    "uninstall_app": Step("contain", "On the phone, open Settings > Apps, find the app named in the alert and "
                          "uninstall it. If Uninstall is greyed out, first turn it off under Settings > Security > "
                          "Device admin apps.", *NIST),
    "check_device_admin": Step("check", "Open Settings > Security > Device admin apps: only apps you trust (such "
                               "as the Headwind MDM agent) should be listed. Turn off any others.",
                               *_attack("M1007", "Caution with Device Administrator Access")),
    "unknown_sources": Step("recover", "Turn off \"Install unknown apps\" for every app (Settings > Apps > Special "
                            "app access), so apps only come from a source you trust.", *_attack("M1011", "User Guidance")),
    "android_update": Step("recover", "Update Android (Settings > System > Software update) and the apps on the "
                           "phone.", *_attack("M1001", "Security Updates")),
    "get_help": Step("recover", "If any check finds something, or you are unsure, ask someone technical for "
                     "help and show them this page.", *NIST),
}

# Wazuh writes MITRE tactic names; each maps to the steps that answer it.
TACTIC_STEPS: dict[str, list[str]] = {
    "Initial Access": ["full_scan", "check_accounts", "update"],
    "Execution": ["full_scan", "check_startup"],
    "Persistence": ["check_startup", "check_accounts", "full_scan"],
    "Privilege Escalation": ["check_admins", "update"],
    "Defense Evasion": ["check_protection", "full_scan"],
    "Credential Access": ["passwords", "check_accounts", "mfa"],
    "Discovery": ["full_scan"],
    "Lateral Movement": ["disconnect", "passwords", "full_scan"],
    "Collection": ["disconnect", "passwords"],
    "Exfiltration": ["disconnect", "passwords"],
    "Command and Control": ["disconnect", "full_scan", "dns_filter"],
    "Impact": ["full_scan", "backup"],
}

# For alerts without MITRE data: steps by rule.
RULE_STEPS: dict[str, list[str]] = {
    **dict.fromkeys(["23503", "23504", "23505", "23506"], ["update", "remove_unused", "full_scan"]),
    **dict.fromkeys(["202", "203", "204", "205"], ["check_agent", "full_scan"]),
    "100150": ["uninstall_app", "check_device_admin", "unknown_sources", "android_update"],  # malicious app
}
DEFAULT_STEPS = ["full_scan", "check_startup"]  # a Windows device (Wazuh)
ALWAYS = ["disconnect", "passwords", "get_help"]  # every high alert: contain first, help last


def playbook(rule_id: str, tactics: list[str], default: list[str] = DEFAULT_STEPS) -> list[str]:
    """The step ids for an alert, without repeats, in stage order (contain, check, recover).

    `default` is used when neither the tactics nor the rule have steps; it depends on the source.
    """
    picked = [s for t in tactics for s in TACTIC_STEPS.get(t, [])]
    if not picked:
        picked = RULE_STEPS.get(rule_id, default)
    ids = list(dict.fromkeys([*ALWAYS[:2], *picked, *ALWAYS[2:]]))
    return sorted(ids, key=lambda i: STAGES.index(STEPS[i].stage))  # stable: order within a stage kept


# ---- Items ----

def high_items(conn: sqlite3.Connection, now: datetime) -> list[dict]:
    """One item per high-risk pattern the page shows (see the rules above), from every source, newest first."""
    rows = conn.execute(
        "SELECT agent_id, group_key, SUM(timestamp >= ?) AS n, MAX(timestamp) AS last, MIN(timestamp) AS first "
        "FROM alerts WHERE severity = 'high' GROUP BY group_key",
        (wazuh_time(now - WINDOW),),
    ).fetchall()
    items = [item for row in rows if (item := _item(conn, row, now)) is not None]
    items += _event_items(conn, now)
    items.sort(key=lambda i: datetime.fromisoformat(i["lastSeen"]), reverse=True)
    return items


def plan_done(conn: sqlite3.Connection, pattern_key: str, now: datetime) -> bool:
    """True when the page shows this alert group and every step of its plan is ticked."""
    return any(i["patternKey"] == pattern_key and i["progress"]["done"] == i["progress"]["total"] > 0
               for i in high_items(conn, now))


def _item(conn: sqlite3.Connection, group: sqlite3.Row, now: datetime) -> dict | None:
    """The item for one alert group, or None if the page does not show it."""
    agent_id, pattern_key = group["agent_id"], group["group_key"]
    latest = conn.execute(
        "SELECT wazuh_alert_id, rule_id, rule_level, rule_description, raw_json FROM alerts "
        "WHERE group_key = ? AND timestamp = ? ORDER BY rule_level DESC LIMIT 1",
        (pattern_key, group["last"]),
    ).fetchone()
    rule_id = latest["rule_id"]
    raw = json.loads(latest["raw_json"])
    mitre = raw.get("rule", {}).get("mitre", {})
    # A new high alert after the review (for a package: a new high CVE) makes it unreviewed again.
    state = _state(conn, pattern_key, _parse(group["last"]), _parse(newest_news(conn, pattern_key, HIGH_LEVEL)),
                   playbook(rule_id, mitre.get("tactic", [])), now)
    if state is None:
        return None
    return {
        "patternKey": pattern_key,
        "deviceId": f"agent-{agent_id}",
        "deviceName": raw.get("agent", {}).get("name") or f"agent-{agent_id}",
        "itemId": latest["wazuh_alert_id"],  # the newest alert, for Explain
        "source": "Wazuh",
        "ruleId": rule_id,
        "description": (group_title(package_summary(conn, pattern_key)) if is_package_group(pattern_key)
                        else latest["rule_description"]),
        "level": latest["rule_level"],
        "severity": "high",
        "firstSeen": group["first"],
        "lastSeen": group["last"],
        "count": group["n"],  # high alerts in the last 7 days
        **state,
        "mitre": {
            "tactics": mitre.get("tactic", []),
            "techniques": [{"id": t, "name": n, "url": technique_url(t)}
                           for t, n in zip(mitre.get("id", []), mitre.get("technique", []))],
        },
        "activity": _activity(conn, agent_id, pattern_key, now),
        "timeline": _timeline(conn, agent_id, group["last"]),
    }


def _state(conn: sqlite3.Connection, pattern_key: str, last: datetime, news: datetime,
           step_ids: list[str], now: datetime) -> dict | None:
    """Review, alarm and checklist of one item, or None if the page does not show it.

    The same rules for every source (see the top of this module). `last` is when
    the item last happened; a review older than `news` no longer counts.
    """
    review = _review(conn, pattern_key, now)
    reviewed = (review is not None and review["status"] != "came_back"
                and datetime.fromisoformat(review["reviewedAt"]) >= news)
    outcome = review["outcome"] if reviewed else None
    if outcome is None and last < now - WINDOW:
        return None  # not reviewed, and too old
    if outcome == "hidden":
        return None  # looks fine or settled: on the Reviewed page only

    ticked = {r["step_id"]: r["done_at"] for r in conn.execute(
        "SELECT step_id, done_at FROM mitigation_steps WHERE pattern_key = ?", (pattern_key,))}
    done = ticked.keys() & set(step_ids)
    # The alarm: until reviewed, and for "I'm worried" until every step is ticked.
    alarm = outcome is None or (outcome == "flagged" and len(done) < len(step_ids))
    if not alarm:
        last_action = max(datetime.fromisoformat(t) for t in [review["reviewedAt"], *ticked.values()])
        if last_action < now - KEEP_REVIEWED:
            return None
    return {
        "reviewed": reviewed,
        "review": review,
        "alarm": alarm,
        "steps": [{"id": i, "stage": STEPS[i].stage, "text": STEPS[i].text, "source": STEPS[i].source,
                   "url": STEPS[i].url, "done": i in done} for i in step_ids],
        "progress": {"done": len(done), "total": len(step_ids)},
    }


# Single-event sources: table, device column, review-key prefix, device id prefix, source name, default steps.
EVENT_SOURCES = (
    ("posture_events", "device_number", "headwind", "hw-", "Headwind MDM", ["check_device_admin", "android_update"]),
    ("dns_events", "client_address", "dns", "dns-", "DNS filter", ["dns_filter"]),
)


def _event_items(conn: sqlite3.Connection, now: datetime) -> list[dict]:
    """Items for high Headwind posture events and DNS events: one per event."""
    items = []
    for table, column, key_prefix, id_prefix, source, default in EVENT_SOURCES:
        for row in conn.execute(f"SELECT * FROM {table} WHERE severity = 'high'").fetchall():
            device = row[column]
            key = f"{key_prefix}:{device}:{row['id']}"  # the same key as its explanation and review
            when = datetime.fromisoformat(row["timestamp"])
            state = _state(conn, key, when, when, playbook(row["rule_id"], [], default), now)
            if state is None:
                continue
            items.append({
                "patternKey": key,
                "deviceId": f"{id_prefix}{device}",
                "deviceName": _event_device_name(conn, table, device),
                "itemId": str(row["id"]),  # for Explain
                "source": source,
                "ruleId": row["rule_id"],
                "description": row["summary"],  # fixed template; may hold an app or domain name (plain text only)
                "level": row["level"],
                "severity": "high",
                "firstSeen": row["timestamp"],
                "lastSeen": row["timestamp"],
                "count": 1,
                **state,
                "mitre": {"tactics": [], "techniques": []},
                "activity": _event_activity(conn, table, column, device, row["rule_id"], now),
                "timeline": _event_timeline(conn, table, column, device, when),
            })
    return items


def _event_device_name(conn: sqlite3.Connection, table: str, device: str) -> str:
    """A Headwind device number as is; for DNS, the DNS server's name for the address, if any."""
    if table == "dns_events":
        row = conn.execute("SELECT name FROM dns_clients WHERE address = ?", (device,)).fetchone()
        return (row["name"] if row and row["name"] else device)
    return device


def _event_activity(conn: sqlite3.Connection, table: str, column: str, device: str, rule_id: str,
                    now: datetime) -> dict:
    """Is it still happening? Events from this device, and of this rule, in the last hour."""
    any_rule, same_rule = conn.execute(
        f"SELECT COUNT(*), SUM(rule_id = ?) FROM {table} WHERE {column} = ? AND timestamp >= ?",
        (rule_id, device, (now - timedelta(hours=1)).isoformat()),
    ).fetchone()
    return {"alertsLastHour": any_rule, "sameAlertLastHour": same_rule or 0}


def _event_timeline(conn: sqlite3.Connection, table: str, column: str, device: str, centre: datetime) -> list[dict]:
    """Other events of the device in the hour before and after this one."""
    rows = conn.execute(
        f"SELECT id, timestamp, rule_id, level, severity, summary FROM {table} "
        f"WHERE {column} = ? AND timestamp >= ? AND timestamp <= ? ORDER BY timestamp DESC LIMIT ?",
        (device, (centre - TIMELINE_SPAN).isoformat(), (centre + TIMELINE_SPAN).isoformat(), TIMELINE_LIMIT),
    )
    return [{"id": str(r["id"]), "time": local_time(r["timestamp"]), "timestamp": r["timestamp"],
             "ruleId": r["rule_id"], "level": r["level"], "severity": r["severity"],
             "description": r["summary"]} for r in rows]


def _review(conn: sqlite3.Connection, pattern_key: str, now: datetime) -> dict | None:
    """The user's decision for the pattern, if any: outcome, current status and when."""
    row = conn.execute("SELECT * FROM reviews WHERE pattern_key = ?", (pattern_key,)).fetchone()
    if row is None:
        return None
    return {"id": row["id"], "outcome": row["outcome"], "status": review_state(conn, row, now)["status"],
            "reviewedAt": row["reviewed_at"]}


def _activity(conn: sqlite3.Connection, agent_id: str, pattern_key: str, now: datetime) -> dict:
    """Is it still happening? Alerts from this device, and of this group, in the last hour."""
    since = wazuh_time(now - timedelta(hours=1))
    any_rule, same_rule = conn.execute(
        "SELECT COUNT(*), SUM(group_key = ?) FROM alerts WHERE agent_id = ? AND timestamp >= ?",
        (pattern_key, agent_id, since),
    ).fetchone()
    return {"alertsLastHour": any_rule, "sameAlertLastHour": same_rule or 0}


def _timeline(conn: sqlite3.Connection, agent_id: str, last: str) -> list[dict]:
    """Other alerts on the device in the hour before and after the newest high alert."""
    centre = _parse(last)
    rows = conn.execute(
        "SELECT wazuh_alert_id, timestamp, rule_id, rule_level, severity, rule_description FROM alerts "
        "WHERE agent_id = ? AND timestamp >= ? AND timestamp < ? ORDER BY timestamp DESC LIMIT ?",
        (agent_id, wazuh_time(centre - TIMELINE_SPAN),
         wazuh_time(centre + TIMELINE_SPAN + timedelta(seconds=1)), TIMELINE_LIMIT),
    )
    return [{"id": r["wazuh_alert_id"], "time": local_time(r["timestamp"]), "timestamp": r["timestamp"],
             "ruleId": r["rule_id"], "level": r["rule_level"], "severity": r["severity"],
             "description": r["rule_description"]} for r in rows]


def technique_url(technique_id: str) -> str:
    """The ATT&CK page of a technique: T1565.001 -> /techniques/T1565/001/."""
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def _parse(wazuh_timestamp: str) -> datetime:
    """A Wazuh timestamp such as 2026-11-25T16:37:00.724+0000, as a datetime."""
    return datetime.strptime(wazuh_timestamp, "%Y-%m-%dT%H:%M:%S.%f%z")


def alarms(items: list[dict]) -> list[dict]:
    """The items that raise the alarm (glow, arrows, pop-ups), in short form."""
    return [{"patternKey": i["patternKey"], "deviceId": i["deviceId"], "deviceName": i["deviceName"],
             "description": i["description"], "lastSeen": i["lastSeen"]} for i in items if i["alarm"]]



# ---- Checklist ----

def set_step(conn: sqlite3.Connection, pattern_key: str, step_id: str, done: bool,
             now: datetime | None = None) -> None:
    """Tick or untick one step of an item's plan."""
    if step_id not in STEPS:
        raise ValueError(f"Unknown step {step_id}")
    with conn:
        if done:
            conn.execute(
                "INSERT OR IGNORE INTO mitigation_steps (pattern_key, step_id, done_at) VALUES (?, ?, ?)",
                (pattern_key, step_id, (now or datetime.now(timezone.utc)).isoformat()),
            )
        else:
            conn.execute("DELETE FROM mitigation_steps WHERE pattern_key = ? AND step_id = ?",
                         (pattern_key, step_id))
