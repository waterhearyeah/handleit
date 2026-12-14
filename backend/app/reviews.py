"""What the household decided about an alert after reading Llama's explanation.

After the conclusion, the user picks one outcome for the pattern the
explanation covers (one Wazuh rule on one device, or one posture event). A low
or medium alert can also be hidden straight away with "Looks fine" on the
device page, without answering the questions:

- hidden:   moves off the device page to the Reviewed page. A high alert hidden
            after every step of its mitigation plan was ticked is "settled". For a group of
            Wazuh alerts (a rule, or a vulnerable package: app/alert_groups.py),
            new alerts stay hidden too, unless they spike (see review_state).
- watching: stays on the device page with a Watching tag.
- flagged:  stays, pinned to the top with a Flagged tag, and shows the fixed
            "I'm worried" steps (app/recommendations.py).

Only the current decision is kept per pattern. Nothing here changes severity,
and nothing here calls the AI.
"""

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from app.alert_groups import group_title, is_alert_group, is_package_group, package_summary
from app.explain import ExplainError, wazuh_time, what_you_can_do
from app.recommendations import WORRIED_GET_HELP, WORRIED_STEPS
from app.severity import severity_from_level

OUTCOMES = ("hidden", "watching", "flagged")
STATUSES = OUTCOMES + ("came_back",)  # came_back: hidden, but new alerts spiked
SEVERITIES = ("low", "medium", "high")
SPIKE_FACTOR = 3  # a hidden rule comes back above 3x its daily average in 24 hours
BASELINE_DAYS = 7  # the daily average is taken over the 7 days before hiding
HIGH_LEVEL = 12  # any new alert at this level or above always comes back


# ---- Saving decisions ----

def save_review(conn: sqlite3.Connection, device: dict, explanation_id: int, outcome: str,
                now: datetime | None = None, quick: bool = False, settled: bool = False) -> dict:
    """Store the user's outcome for an explained pattern and return the review.

    `quick` is the device page's "Looks fine" button: it may hide an alert
    without answering the questions (the caller refuses high alerts).
    `settled` marks a hidden alert whose mitigation plan was finished (the caller checks the steps).
    """
    now = now or datetime.now(timezone.utc)
    if outcome not in OUTCOMES:
        raise ExplainError(f"Outcome must be one of: {', '.join(OUTCOMES)}")
    expl = conn.execute("SELECT * FROM explanations WHERE id = ?", (explanation_id,)).fetchone()
    if expl is None or expl["device_id"] != device["id"]:
        raise ExplainError(f"No explanation {explanation_id} for device {device['id']}", 404)
    if not expl["conclusion_json"] and not (quick and outcome == "hidden"):
        raise ExplainError("Answer Llama's questions and get a conclusion before choosing an outcome")

    covered_until = daily_average = None
    if is_alert_group(expl["cache_key"]):
        covered_until, recent = conn.execute(
            "SELECT MAX(timestamp), SUM(timestamp >= ?) FROM alerts WHERE group_key = ?",
            (wazuh_time(now - timedelta(days=BASELINE_DAYS)), expl["cache_key"]),
        ).fetchone()
        daily_average = (recent or 0) / BASELINE_DAYS
    with conn:
        # Update in place, so the review keeps its id when the decision changes.
        conn.execute(
            "INSERT INTO reviews (pattern_key, device_id, device_name, explanation_id, outcome, "
            "reviewed_at, covered_until, daily_average, settled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (pattern_key) DO UPDATE SET device_name = excluded.device_name, "
            "explanation_id = excluded.explanation_id, outcome = excluded.outcome, "
            "reviewed_at = excluded.reviewed_at, covered_until = excluded.covered_until, "
            "daily_average = excluded.daily_average, settled = excluded.settled",
            (expl["cache_key"], device["id"], device.get("name") or device["id"], explanation_id,
             outcome, now.isoformat(), covered_until, daily_average, int(settled and outcome == "hidden")),
        )
    review_id = conn.execute(
        "SELECT id FROM reviews WHERE pattern_key = ?", (expl["cache_key"],)
    ).fetchone()[0]
    return get_review(conn, review_id, now)


def delete_review(conn: sqlite3.Connection, review_id: int) -> None:
    """Bring a pattern back: forget the decision. The explanation and answers are kept."""
    with conn:
        deleted = conn.execute("DELETE FROM reviews WHERE id = ?", (review_id,)).rowcount
    if not deleted:
        raise ExplainError(f"No review {review_id}", 404)


# ---- Current state ----

def review_state(conn: sqlite3.Connection, row: sqlite3.Row, now: datetime) -> dict:
    """A review's current status and, for a group of Wazuh alerts, what arrived since.

    A hidden rule comes back ("came_back") when, in the last 24 hours, more new
    alerts arrived than SPIKE_FACTOR x its daily average before hiding, or when
    any new alert is at HIGH_LEVEL or above. A rule that was rare before
    (average near 0) therefore comes back on its very next alert.

    A hidden vulnerable package counts new CVEs instead of alerts, because
    Wazuh re-reports the CVEs it already knows on every scan. It comes back when
    a new CVE is at HIGH_LEVEL or above; there is no spike rule for it.
    """
    state = {"status": row["outcome"], "newSince": None, "newLast24h": None, "comesBackAbove": None,
             "newUnit": None}
    key = row["pattern_key"]
    if not is_alert_group(key):
        return state  # a posture or DNS event: hiding covers that one event only
    since, day_ago = row["covered_until"] or "", wazuh_time(now - timedelta(hours=24))
    if is_package_group(key):
        new_since, new_24h, top_level = conn.execute(
            "SELECT COUNT(*), SUM(first >= ?), MAX(level) FROM (SELECT MIN(timestamp) AS first, "
            "MAX(rule_level) AS level FROM alerts WHERE group_key = ? GROUP BY cve HAVING MIN(timestamp) > ?)",
            (day_ago, key, since),
        ).fetchone()
        threshold, unit = None, "vulnerabilities"
    else:
        new_since, new_24h, top_level = conn.execute(
            "SELECT COUNT(*), SUM(timestamp >= ?), MAX(rule_level) FROM alerts WHERE group_key = ? AND timestamp > ?",
            (day_ago, key, since),
        ).fetchone()
        threshold, unit = SPIKE_FACTOR * (row["daily_average"] or 0), "alerts"
    new_24h = new_24h or 0
    state.update(newSince=new_since, newLast24h=new_24h, newUnit=unit)
    if row["outcome"] == "hidden":
        state["comesBackAbove"] = None if threshold is None else round(threshold, 1)
        if (threshold is not None and new_24h > threshold) or (top_level or 0) >= HIGH_LEVEL:
            state["status"] = "came_back"
    return state


def device_reviews(conn: sqlite3.Connection, device_id: str, now: datetime) -> dict[str, dict]:
    """Every review of a device, by pattern key, with its current status."""
    rows = conn.execute("SELECT * FROM reviews WHERE device_id = ?", (device_id,)).fetchall()
    return {r["pattern_key"]: {**review_state(conn, r, now), "coveredUntil": r["covered_until"]}
            for r in rows}


def review_tag(review: dict | None, timestamp: str) -> str | None:
    """How one alert or posture event shows: "hidden", "back", "watching", "flagged" or None.

    When a hidden rule comes back, only alerts newer than the review show
    (tagged "back"); the ones already reviewed stay hidden.
    """
    if review is None:
        return None
    if review["status"] == "came_back":
        return "back" if timestamp > (review["coveredUntil"] or "") else "hidden"
    return review["status"]


# ---- The Reviewed page ----

def get_review(conn: sqlite3.Connection, review_id: int, now: datetime | None = None) -> dict:
    """One review as the Reviewed page shows it."""
    row = conn.execute("SELECT * FROM reviews WHERE id = ?", (review_id,)).fetchone()
    if row is None:
        raise ExplainError(f"No review {review_id}", 404)
    return _entry(conn, row, now or datetime.now(timezone.utc))


def review_for_explanation(conn: sqlite3.Connection, explanation_id: int,
                           now: datetime | None = None) -> dict | None:
    """The review that uses this explanation, if the user has decided yet."""
    row = conn.execute("SELECT * FROM reviews WHERE explanation_id = ?", (explanation_id,)).fetchone()
    return _entry(conn, row, now or datetime.now(timezone.utc)) if row else None


def list_reviews(conn: sqlite3.Connection, now: datetime | None = None, device_id: str | None = None,
                 outcome: str | None = None, severity: str | None = None) -> list[dict]:
    """Reviews for the Reviewed page: flagged first, then the most recently reviewed.

    `outcome` filters on the current status, so "came_back" is a valid filter.
    """
    now = now or datetime.now(timezone.utc)
    if outcome and outcome not in STATUSES:
        raise ExplainError(f"outcome must be one of: {', '.join(STATUSES)}")
    if severity and severity not in SEVERITIES:
        raise ExplainError(f"severity must be one of: {', '.join(SEVERITIES)}")
    if device_id:
        rows = conn.execute("SELECT * FROM reviews WHERE device_id = ?", (device_id,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM reviews").fetchall()
    entries = [
        e for e in (_entry(conn, r, now) for r in rows)
        if (not outcome or e["status"] == outcome) and (not severity or e["severity"] == severity)
    ]
    entries.sort(key=lambda e: e["reviewedAt"], reverse=True)
    entries.sort(key=lambda e: e["status"] != "flagged")  # stable: flagged first, order kept
    return entries


def _entry(conn: sqlite3.Connection, row: sqlite3.Row, now: datetime) -> dict:
    """Shape one review for the API, with what was reviewed and what was said."""
    state = review_state(conn, row, now)
    expl = conn.execute("SELECT * FROM explanations WHERE id = ?", (row["explanation_id"],)).fetchone()
    explanation = json.loads(expl["explanation_json"])
    conclusion = json.loads(expl["conclusion_json"]) if expl["conclusion_json"] else None
    item = _item_summary(conn, row["pattern_key"], expl["item_id"])
    return {
        "id": row["id"],
        "deviceId": row["device_id"],
        "deviceName": row["device_name"],
        **item,
        "outcome": row["outcome"],
        "settled": bool(row["settled"]),  # hidden after the whole mitigation plan was done
        "status": state["status"],
        "reviewedAt": row["reviewed_at"],
        "newSince": state["newSince"],
        "newLast24h": state["newLast24h"],
        "comesBackAbove": state["comesBackAbove"],
        "newUnit": state["newUnit"],  # "alerts", or "vulnerabilities" for a package (new CVEs)
        "explanationId": expl["id"],
        "itemId": expl["item_id"],
        "questions": explanation["questions"],
        "answers": json.loads(expl["answers_json"]) if expl["answers_json"] else None,
        "conclusion": {"summary": conclusion["summary"]} if conclusion else None,
        "whatYouCanDo": what_you_can_do(item["ruleId"], conclusion, item["severity"])[0],  # fixed wording
        "worriedSteps": (
            {"steps": WORRIED_STEPS, "getHelp": WORRIED_GET_HELP} if row["outcome"] == "flagged" else None
        ),
    }


def _item_summary(conn: sqlite3.Connection, key: str, item_id: str) -> dict:
    """Source, rule, description and severity of what was reviewed."""
    if is_alert_group(key):
        query = "SELECT rule_id, rule_level AS level, rule_description AS description FROM alerts WHERE "
        row = conn.execute(query + "group_key = ? ORDER BY rule_level DESC, timestamp DESC LIMIT 1", (key,)).fetchone()
        if row is None:  # a review of a CVE rule from before vulnerabilities were grouped by package
            row = conn.execute(query + "wazuh_alert_id = ?", (item_id,)).fetchone()
        source, rule_id = "Wazuh", row["rule_id"]
        if is_package_group(key):
            row = {**dict(row), "description": group_title(package_summary(conn, key))}
    elif key.startswith("dns:"):
        row = conn.execute(
            "SELECT rule_id, level, summary AS description FROM dns_events WHERE id = ?", (item_id,)
        ).fetchone()
        source, rule_id = "DNS filter", row["rule_id"]
    else:
        row = conn.execute(
            "SELECT rule_id, level, summary AS description FROM posture_events WHERE id = ?", (item_id,)
        ).fetchone()
        source, rule_id = "Headwind MDM", row["rule_id"]
    return {
        "source": source,
        "ruleId": rule_id,
        "description": row["description"],
        "level": row["level"],
        "severity": severity_from_level(row["level"]),  # from the rule, never from the AI
    }
