"""What the household decided about an alert after reading Llama's explanation.

After the conclusion, the user picks one outcome for the pattern the
explanation covers (one Wazuh rule on one device, or one posture event):

- hidden:   moves off the device page to the Reviewed page. For a Wazuh rule,
            new alerts stay hidden too, unless they spike (see review_state).
- watching: stays on the device page with a Watching tag.
- flagged:  stays, pinned to the top with a Flagged tag, and Llama is asked
            for concrete steps to check or contain the problem.

Only the current decision is kept per pattern. Nothing here changes severity.
"""

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from app.explain import (
    WORRIED_SCHEMA,
    ExplainError,
    ask,
    clean_worried,
    item_context,
    wazuh_time,
    worried_prompt,
)
from app.ollama_client import OllamaClient, OllamaError
from app.severity import severity_from_level

OUTCOMES = ("hidden", "watching", "flagged")
STATUSES = OUTCOMES + ("came_back",)  # came_back: hidden, but new alerts spiked
SEVERITIES = ("low", "medium", "high")
SPIKE_FACTOR = 3  # a hidden rule comes back above 3x its daily average in 24 hours
BASELINE_DAYS = 7  # the daily average is taken over the 7 days before hiding
HIGH_LEVEL = 12  # any new alert at this level or above always comes back


def wazuh_pattern(key: str) -> tuple[str, str] | None:
    """Return (agent id, rule id) for a Wazuh pattern key, or None for a posture event."""
    source, _, rest = key.partition(":")
    if source != "wazuh":
        return None
    agent_id, _, rule_id = rest.partition(":")
    return agent_id, rule_id


# ---- Saving decisions ----

def save_review(conn: sqlite3.Connection, client: OllamaClient, device: dict, explanation_id: int,
                outcome: str, now: datetime | None = None) -> dict:
    """Store the user's outcome for an explained pattern; for "flagged", also ask Llama for steps.

    If Llama cannot write the steps, the flag is still saved and `stepsError` says why.
    """
    now = now or datetime.now(timezone.utc)
    if outcome not in OUTCOMES:
        raise ExplainError(f"Outcome must be one of: {', '.join(OUTCOMES)}")
    expl = conn.execute("SELECT * FROM explanations WHERE id = ?", (explanation_id,)).fetchone()
    if expl is None or expl["device_id"] != device["id"]:
        raise ExplainError(f"No explanation {explanation_id} for device {device['id']}", 404)
    if not expl["conclusion_json"]:
        raise ExplainError("Answer Llama's questions and get a conclusion before choosing an outcome")

    covered_until = daily_average = None
    pattern = wazuh_pattern(expl["cache_key"])
    if pattern:
        agent_id, rule_id = pattern
        covered_until, recent = conn.execute(
            "SELECT MAX(timestamp), SUM(timestamp >= ?) FROM alerts WHERE agent_id = ? AND rule_id = ?",
            (wazuh_time(now - timedelta(days=BASELINE_DAYS)), agent_id, rule_id),
        ).fetchone()
        daily_average = (recent or 0) / BASELINE_DAYS
    with conn:
        # Update in place, so the review keeps its id when the decision changes.
        conn.execute(
            "INSERT INTO reviews (pattern_key, device_id, device_name, explanation_id, outcome, "
            "reviewed_at, covered_until, daily_average) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (pattern_key) DO UPDATE SET device_name = excluded.device_name, "
            "explanation_id = excluded.explanation_id, outcome = excluded.outcome, "
            "reviewed_at = excluded.reviewed_at, covered_until = excluded.covered_until, "
            "daily_average = excluded.daily_average, worried_steps_json = NULL",
            (expl["cache_key"], device["id"], device.get("name") or device["id"], explanation_id,
             outcome, now.isoformat(), covered_until, daily_average),
        )
    review_id = conn.execute(
        "SELECT id FROM reviews WHERE pattern_key = ?", (expl["cache_key"],)
    ).fetchone()[0]

    steps_error = None
    if outcome == "flagged":
        try:
            return ask_worried_steps(conn, client, device, review_id, now)
        except OllamaError as exc:
            steps_error = str(exc)  # the flag stays; the UI offers "Try again"
    return {**get_review(conn, review_id, now), "stepsError": steps_error}


def ask_worried_steps(conn: sqlite3.Connection, client: OllamaClient, device: dict, review_id: int,
                      now: datetime | None = None) -> dict:
    """Ask Llama for concrete steps for a flagged pattern, store them and return the review."""
    now = now or datetime.now(timezone.utc)
    row = conn.execute(
        "SELECT r.device_id, r.outcome, e.item_id, e.explanation_json, e.conclusion_json "
        "FROM reviews r JOIN explanations e ON e.id = r.explanation_id WHERE r.id = ?",
        (review_id,),
    ).fetchone()
    if row is None or row["device_id"] != device["id"]:
        raise ExplainError(f"No review {review_id} for device {device['id']}", 404)
    if row["outcome"] != "flagged":
        raise ExplainError("Steps are only written for alerts you flagged as worrying")
    ctx = item_context(conn, device["id"], row["item_id"], now)
    prompt = worried_prompt(device, ctx["facts"], ctx["data"], json.loads(row["explanation_json"]),
                            json.loads(row["conclusion_json"]))
    steps = ask(client, prompt, WORRIED_SCHEMA, clean_worried)
    with conn:
        conn.execute("UPDATE reviews SET worried_steps_json = ? WHERE id = ?", (json.dumps(steps), review_id))
    return {**get_review(conn, review_id, now), "stepsError": None}


def delete_review(conn: sqlite3.Connection, review_id: int) -> None:
    """Bring a pattern back: forget the decision. The explanation and answers are kept."""
    with conn:
        deleted = conn.execute("DELETE FROM reviews WHERE id = ?", (review_id,)).rowcount
    if not deleted:
        raise ExplainError(f"No review {review_id}", 404)


# ---- Current state ----

def review_state(conn: sqlite3.Connection, row: sqlite3.Row, now: datetime) -> dict:
    """A review's current status and, for a Wazuh rule, how many new alerts arrived since.

    A hidden Wazuh rule comes back ("came_back") when, in the last 24 hours,
    more new alerts arrived than SPIKE_FACTOR x its daily average before hiding,
    or when any new alert is at HIGH_LEVEL or above. A rule that was rare before
    (average near 0) therefore comes back on its very next alert.
    """
    state = {"status": row["outcome"], "newSince": None, "newLast24h": None, "comesBackAbove": None}
    pattern = wazuh_pattern(row["pattern_key"])
    if pattern is None:
        return state  # a posture event: hiding covers that one event only
    agent_id, rule_id = pattern
    new_since, new_24h, top_level = conn.execute(
        "SELECT COUNT(*), SUM(timestamp >= ?), MAX(rule_level) FROM alerts "
        "WHERE agent_id = ? AND rule_id = ? AND timestamp > ?",
        (wazuh_time(now - timedelta(hours=24)), agent_id, rule_id, row["covered_until"] or ""),
    ).fetchone()
    new_24h = new_24h or 0
    threshold = SPIKE_FACTOR * (row["daily_average"] or 0)
    state.update(newSince=new_since, newLast24h=new_24h)
    if row["outcome"] == "hidden":
        state["comesBackAbove"] = round(threshold, 1)
        if new_24h > threshold or (top_level or 0) >= HIGH_LEVEL:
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
    steps = json.loads(row["worried_steps_json"]) if row["worried_steps_json"] else None
    return {
        "id": row["id"],
        "deviceId": row["device_id"],
        "deviceName": row["device_name"],
        **_item_summary(conn, row["pattern_key"], expl["item_id"]),
        "outcome": row["outcome"],
        "status": state["status"],
        "reviewedAt": row["reviewed_at"],
        "newSince": state["newSince"],
        "newLast24h": state["newLast24h"],
        "comesBackAbove": state["comesBackAbove"],
        "explanationId": expl["id"],
        "itemId": expl["item_id"],
        "questions": explanation["questions"],
        "answers": json.loads(expl["answers_json"]) if expl["answers_json"] else None,
        "conclusion": (
            {"summary": conclusion["summary"], "nextSteps": conclusion["next_steps"]}
            if conclusion else None
        ),
        "worriedSteps": {"steps": steps["steps"], "getHelp": steps["get_help"]} if steps else None,
    }


def _item_summary(conn: sqlite3.Connection, key: str, item_id: str) -> dict:
    """Source, rule, description and severity of what was reviewed."""
    pattern = wazuh_pattern(key)
    if pattern:
        agent_id, rule_id = pattern
        row = conn.execute(
            "SELECT rule_level AS level, rule_description AS description FROM alerts "
            "WHERE agent_id = ? AND rule_id = ? ORDER BY timestamp DESC LIMIT 1",
            (agent_id, rule_id),
        ).fetchone()
        source = "Wazuh"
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
