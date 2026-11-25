"""Tests for reviews: outcomes after Llama's conclusion, hiding, the spike rule, the Reviewed page."""

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import devices as devices_module
from app.db import connect
from app.devices import device_posture, posture_counts, split_alerts
from app.explain import ExplainError, answer_questions, explain
from app.headwind_poller import poll_once
from app.ingester import ingest_once
from app.ollama_client import OllamaClient
from app.reviews import (
    ask_worried_steps,
    delete_review,
    list_reviews,
    review_for_explanation,
    save_review,
)

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
LAPTOP = {"id": "agent-002", "name": "dino360ver", "kind": "laptop", "os": "Windows 11"}
PHONE = {"id": "hw-realphone", "name": "samsung galaxy", "kind": "phone", "os": "Android 11"}

EXPLANATION = {
    "summary": "Registry values changed.",
    "why_it_repeats": "Windows updates change many values.",
    "possible_reasons": ["A Windows update", "A new program"],
    "harm": "Malware could change settings.",
    "questions": ["Did Windows update today?"],
    "next_steps": ["Check Windows Update."],
}
CONCLUSION = {"summary": "Most likely the update.", "next_steps": ["Nothing to do."]}
WORRIED = {"steps": ["Run a full antivirus scan.", "Check installed programs."],
           "get_help": "If the scan finds anything, ask a technician."}


def wazuh_ts(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000+0000")


class Alerts:
    """Writes alerts.json lines and ingests them, like the real ingester would."""

    def __init__(self, path, conn) -> None:
        self.path, self.conn, self.n = path, conn, 0
        path.write_bytes(b"")

    def add(self, when: datetime, rule_id: str = "752", level: int = 5, agent_id: str = "002",
            count: int = 1) -> str:
        lines = b""
        for _ in range(count):
            self.n += 1
            alert = {"timestamp": wazuh_ts(when + timedelta(seconds=self.n)),
                     "rule": {"id": rule_id, "level": level, "description": f"Rule {rule_id}"},
                     "agent": {"id": agent_id}, "data": {}, "id": f"1795.{self.n}"}
            lines += json.dumps(alert).encode() + b"\n"
        with open(self.path, "ab") as f:
            f.write(lines)
        ingest_once(self.conn, self.path)
        return f"1795.{self.n}"  # id of the last alert added


class FakeOllama:
    """Plays Ollama's /api/chat; returns the queued answers in order and records the requests."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.requests: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(json.loads(request.content))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(200, json={"message": {"content": json.dumps(answer)}})


def client(fake) -> OllamaClient:
    return OllamaClient("http://ollama.test", "llama3.2:3b", 5, transport=httpx.MockTransport(fake))


@pytest.fixture
def conn(tmp_path, monkeypatch):
    db = tmp_path / "test.db"
    monkeypatch.setattr(devices_module.settings, "database_path", str(db))
    return connect(db)


@pytest.fixture
def alerts(tmp_path, conn):
    return Alerts(tmp_path / "alerts.json", conn)


def explained(conn, device: dict, item_id: str, *extra) -> dict:
    """Explain an item and answer its question, as the user would before choosing an outcome."""
    fake = FakeOllama(EXPLANATION, CONCLUSION, *extra)
    llama = client(fake)
    first = explain(conn, llama, device, item_id, now=NOW)
    answer_questions(conn, llama, device, first["id"], ["yes"], now=NOW)
    return {"id": first["id"], "llama": llama, "fake": fake}


def hide(conn, alert_id: str, device: dict = LAPTOP) -> dict:
    e = explained(conn, device, alert_id)
    return save_review(conn, e["llama"], device, e["id"], "hidden", now=NOW)


def visible_rules(conn, at: datetime) -> list[str]:
    return [a["ruleId"] for a in split_alerts(conn, "002", at)[0]]


# ---- Choosing an outcome ----

def test_outcome_needs_a_conclusion_first(conn, alerts):
    alert_id = alerts.add(NOW - timedelta(hours=1))
    llama = client(FakeOllama(EXPLANATION))
    first = explain(conn, llama, LAPTOP, alert_id, now=NOW)

    with pytest.raises(ExplainError, match="get a conclusion"):
        save_review(conn, llama, LAPTOP, first["id"], "hidden", now=NOW)


def test_unknown_outcome_or_other_device_is_rejected(conn, alerts):
    e = explained(conn, LAPTOP, alerts.add(NOW - timedelta(hours=1)))

    with pytest.raises(ExplainError, match="Outcome must be one of"):
        save_review(conn, e["llama"], LAPTOP, e["id"], "ignore", now=NOW)
    with pytest.raises(ExplainError, match="No explanation"):
        save_review(conn, e["llama"], PHONE, e["id"], "hidden", now=NOW)


def test_changing_the_decision_keeps_the_review_id(conn, alerts):
    e = explained(conn, LAPTOP, alerts.add(NOW - timedelta(hours=1)))

    first = save_review(conn, e["llama"], LAPTOP, e["id"], "hidden", now=NOW)
    second = save_review(conn, e["llama"], LAPTOP, e["id"], "watching", now=NOW)

    assert second["id"] == first["id"]
    assert second["outcome"] == second["status"] == "watching"
    assert review_for_explanation(conn, e["id"], now=NOW)["id"] == first["id"]


# ---- Hiding and the spike rule ----

def test_hidden_rule_leaves_the_device_list_and_counts(conn, alerts):
    alerts.add(NOW - timedelta(hours=3), rule_id="752", count=5)
    other = alerts.add(NOW - timedelta(hours=2), rule_id="60122")

    hide(conn, other)

    open_alerts, hidden = split_alerts(conn, "002", NOW)
    assert {a["ruleId"] for a in open_alerts} == {"752"}
    assert hidden == 1
    assert all(a["review"] is None for a in open_alerts)


def test_noisy_rule_stays_hidden_until_new_alerts_spike(conn, alerts):
    # 14 alerts in the 7 days before hiding: 2 a day, so it comes back above 6 in 24 h.
    for day in range(1, 8):
        alerts.add(NOW - timedelta(days=day) + timedelta(hours=1), count=2)
    review = hide(conn, "1795.1")
    assert review["comesBackAbove"] == 6.0

    alerts.add(NOW + timedelta(hours=1), count=6)
    later = NOW + timedelta(hours=8)
    assert visible_rules(conn, later) == []
    assert list_reviews(conn, later)[0]["status"] == "hidden"
    assert list_reviews(conn, later)[0]["newSince"] == 6

    alerts.add(NOW + timedelta(hours=2), count=1)  # 7 new in 24 h: above 6
    open_alerts, hidden = split_alerts(conn, "002", later)
    assert [a["review"] for a in open_alerts] == ["back"] * 7  # only the new ones come back
    assert list_reviews(conn, later)[0]["status"] == "came_back"


def test_rare_rule_comes_back_on_its_next_alert(conn, alerts):
    alert_id = alerts.add(NOW - timedelta(days=9), rule_id="60122")  # nothing in the last 7 days
    assert hide(conn, alert_id)["comesBackAbove"] == 0.0

    alerts.add(NOW + timedelta(hours=1), rule_id="60122")

    assert list_reviews(conn, NOW + timedelta(hours=2))[0]["status"] == "came_back"
    assert visible_rules(conn, NOW + timedelta(hours=2)) == ["60122"]


def test_new_high_alert_always_comes_back(conn, alerts):
    for day in range(1, 8):
        alerts.add(NOW - timedelta(days=day) + timedelta(hours=1), rule_id="100", level=12, count=10)
    hide(conn, "1795.1")

    alerts.add(NOW + timedelta(hours=1), rule_id="100", level=12)  # 1 new, far below 30

    assert list_reviews(conn, NOW + timedelta(hours=2))[0]["status"] == "came_back"


def test_bring_back_reopens_and_keeps_the_explanation(conn, alerts):
    alert_id = alerts.add(NOW - timedelta(hours=1))
    review = hide(conn, alert_id)
    assert visible_rules(conn, NOW) == []

    delete_review(conn, review["id"])

    assert visible_rules(conn, NOW) == ["752"]
    assert conn.execute("SELECT answers_json FROM explanations").fetchone()[0] == '["yes"]'
    with pytest.raises(ExplainError, match="No review"):
        delete_review(conn, review["id"])


# ---- Watching and flagged ----

def test_watching_and_flagged_are_tagged_and_flagged_comes_first(conn, alerts):
    watched = alerts.add(NOW - timedelta(hours=1), rule_id="1")
    flagged = alerts.add(NOW - timedelta(hours=5), rule_id="2")
    alerts.add(NOW - timedelta(hours=3), rule_id="3")

    e = explained(conn, LAPTOP, watched)
    save_review(conn, e["llama"], LAPTOP, e["id"], "watching", now=NOW)
    e = explained(conn, LAPTOP, flagged, WORRIED)
    save_review(conn, e["llama"], LAPTOP, e["id"], "flagged", now=NOW)

    tags = [(a["ruleId"], a["review"]) for a in split_alerts(conn, "002", NOW)[0]]
    assert tags == [("2", "flagged"), ("1", "watching"), ("3", None)]


def test_flagging_asks_llama_for_steps_with_device_text_fenced(conn, alerts):
    e = explained(conn, LAPTOP, alerts.add(NOW - timedelta(hours=1)), WORRIED)

    review = save_review(conn, e["llama"], LAPTOP, e["id"], "flagged", now=NOW)

    assert review["worriedSteps"] == {"steps": WORRIED["steps"], "getHelp": WORRIED["get_help"]}
    assert review["stepsError"] is None
    assert review["severity"] == "low"  # still from the rule level
    prompt = e["fake"].requests[-1]["messages"][1]["content"]
    before, block = prompt.split("<data>", 1)
    assert "Most likely the update." in block and "Most likely the update." not in before


def test_flag_is_kept_when_llama_fails_and_steps_can_be_retried(conn, alerts):
    e = explained(conn, LAPTOP, alerts.add(NOW - timedelta(hours=1)), httpx.ConnectError("down"))

    review = save_review(conn, e["llama"], LAPTOP, e["id"], "flagged", now=NOW)

    assert review["status"] == "flagged"
    assert review["worriedSteps"] is None
    assert "Cannot reach Ollama" in review["stepsError"]

    retried = ask_worried_steps(conn, client(FakeOllama(WORRIED)), LAPTOP, review["id"], now=NOW)
    assert retried["worriedSteps"]["steps"] == WORRIED["steps"]


def test_steps_only_for_flagged_reviews(conn, alerts):
    review = hide(conn, alerts.add(NOW - timedelta(hours=1)))

    with pytest.raises(ExplainError, match="only written for alerts you flagged"):
        ask_worried_steps(conn, client(FakeOllama()), LAPTOP, review["id"], now=NOW)


# ---- The Reviewed page ----

def test_review_entry_has_what_the_page_needs(conn, alerts):
    review = hide(conn, alerts.add(NOW - timedelta(hours=1)))

    assert review["deviceName"] == "dino360ver"
    assert review["source"] == "Wazuh" and review["ruleId"] == "752"
    assert review["description"] == "Rule 752" and review["severity"] == "low"
    assert review["questions"] == EXPLANATION["questions"] and review["answers"] == ["yes"]
    assert review["conclusion"] == {"summary": "Most likely the update.", "nextSteps": ["Nothing to do."]}
    assert review["reviewedAt"] == NOW.isoformat()


def test_list_filters_and_puts_flagged_first(conn, alerts):
    low = alerts.add(NOW - timedelta(hours=3), rule_id="1", level=3)
    medium = alerts.add(NOW - timedelta(hours=2), rule_id="2", level=8)
    hide(conn, low)
    e = explained(conn, LAPTOP, medium, WORRIED)
    save_review(conn, e["llama"], LAPTOP, e["id"], "flagged", now=NOW)

    assert [r["ruleId"] for r in list_reviews(conn, NOW)] == ["2", "1"]
    assert [r["ruleId"] for r in list_reviews(conn, NOW, outcome="hidden")] == ["1"]
    assert [r["ruleId"] for r in list_reviews(conn, NOW, severity="medium")] == ["2"]
    assert list_reviews(conn, NOW, device_id="agent-001") == []
    with pytest.raises(ExplainError, match="outcome must be one of"):
        list_reviews(conn, NOW, outcome="gone")
    with pytest.raises(ExplainError, match="severity must be one of"):
        list_reviews(conn, NOW, severity="critical")


# ---- Android posture events ----

class FakeHeadwind:
    def __init__(self, devices):
        self.devices = devices

    def search_devices(self):
        return self.devices


def phone(apps: list[str]) -> dict:
    return {"number": "realphone", "androidVersion": "11", "lastUpdate": int(NOW.timestamp() * 1000),
            "info": {"applications": [{"pkg": p, "version": "1"} for p in apps]}}


def test_hiding_a_posture_event_hides_only_that_event(conn):
    poll_once(conn, FakeHeadwind([phone(["a"])]), NOW, 15)
    poll_once(conn, FakeHeadwind([phone(["a", "b"])]), NOW, 15)  # event: b installed
    first_event = conn.execute("SELECT id FROM posture_events").fetchone()[0]

    review = hide(conn, str(first_event), PHONE)
    poll_once(conn, FakeHeadwind([phone(["a", "b", "c"])]), NOW, 15)  # event: c installed

    assert review["source"] == "Headwind MDM" and review["comesBackAbove"] is None
    posture = device_posture("hw-realphone", now=NOW)
    assert [e["summary"] for e in posture["events"]] == ["New app installed: c"]
    assert posture["hiddenCount"] == 1
    assert posture_counts(conn, "realphone", NOW) == {"low": 1, "medium": 0, "high": 0}
