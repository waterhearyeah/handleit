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
from app.recommendations import WORRIED_GET_HELP, WORRIED_STEPS, default_actions, texts
from app.reviews import (
    delete_review,
    list_reviews,
    review_for_explanation,
    save_review,
)

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
LAPTOP = {"id": "agent-002", "name": "dino360ver", "kind": "laptop", "os": "Windows 11"}
PHONE = {"id": "hw-realphone", "name": "samsung galaxy", "kind": "phone", "os": "Android 11"}

EXPLANATION = {
    "what_happened": "Registry values changed.",
    "why_it_matters": "Malware could change settings.",
    "possible_reasons": ["A Windows update", "A new program"],
    "questions": ["Did Windows update today?"],
}
CONCLUSION = {"summary": "Most likely the update."}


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
    return save_review(conn, device, e["id"], "hidden", now=NOW)


def visible_rules(conn, at: datetime) -> list[str]:
    return [a["ruleId"] for a in split_alerts(conn, "002", at)[0]]


# ---- Choosing an outcome ----

def test_outcome_needs_a_conclusion_first(conn, alerts):
    alert_id = alerts.add(NOW - timedelta(hours=1))
    llama = client(FakeOllama(EXPLANATION))
    first = explain(conn, llama, LAPTOP, alert_id, now=NOW)

    with pytest.raises(ExplainError, match="get a conclusion"):
        save_review(conn, LAPTOP, first["id"], "hidden", now=NOW)


def test_unknown_outcome_or_other_device_is_rejected(conn, alerts):
    e = explained(conn, LAPTOP, alerts.add(NOW - timedelta(hours=1)))

    with pytest.raises(ExplainError, match="Outcome must be one of"):
        save_review(conn, LAPTOP, e["id"], "ignore", now=NOW)
    with pytest.raises(ExplainError, match="No explanation"):
        save_review(conn, PHONE, e["id"], "hidden", now=NOW)


def test_changing_the_decision_keeps_the_review_id(conn, alerts):
    e = explained(conn, LAPTOP, alerts.add(NOW - timedelta(hours=1)))

    first = save_review(conn, LAPTOP, e["id"], "hidden", now=NOW)
    second = save_review(conn, LAPTOP, e["id"], "watching", now=NOW)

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
    save_review(conn, LAPTOP, e["id"], "watching", now=NOW)
    e = explained(conn, LAPTOP, flagged)
    save_review(conn, LAPTOP, e["id"], "flagged", now=NOW)

    tags = [(a["ruleId"], a["review"]) for a in split_alerts(conn, "002", NOW)[0]]
    assert tags == [("2", "flagged"), ("1", "watching"), ("3", None)]


def test_flagging_shows_the_fixed_steps_without_asking_llama(conn, alerts):
    e = explained(conn, LAPTOP, alerts.add(NOW - timedelta(hours=1)))
    calls_before = len(e["fake"].requests)

    review = save_review(conn, LAPTOP, e["id"], "flagged", now=NOW)

    assert review["worriedSteps"] == {"steps": WORRIED_STEPS, "getHelp": WORRIED_GET_HELP}
    assert len(e["fake"].requests) == calls_before  # no Llama call
    assert review["severity"] == "low"  # still from the rule level


def test_only_flagged_reviews_show_the_worried_steps(conn, alerts):
    review = hide(conn, alerts.add(NOW - timedelta(hours=1)))

    assert review["worriedSteps"] is None


# ---- The Reviewed page ----

def test_review_entry_has_what_the_page_needs(conn, alerts):
    review = hide(conn, alerts.add(NOW - timedelta(hours=1)))

    assert review["deviceName"] == "dino360ver"
    assert review["source"] == "Wazuh" and review["ruleId"] == "752"
    assert review["description"] == "Rule 752" and review["severity"] == "low"
    assert review["questions"] == EXPLANATION["questions"] and review["answers"] == ["yes"]
    assert review["conclusion"] == {"summary": "Most likely the update."}
    assert review["whatYouCanDo"] == default_actions("752")  # no actions chosen: the rule's defaults
    assert review["reviewedAt"] == NOW.isoformat()


def test_review_shows_the_actions_chosen_for_the_answers(conn, alerts):
    alert_id = alerts.add(NOW - timedelta(hours=1))
    chosen = {"summary": "Most likely the update.", "actions": ["registry_expected", "full_scan"]}
    llama = client(FakeOllama(EXPLANATION, chosen))
    first = explain(conn, llama, LAPTOP, alert_id, now=NOW)
    answer_questions(conn, llama, LAPTOP, first["id"], ["yes"], now=NOW)

    review = save_review(conn, LAPTOP, first["id"], "hidden", now=NOW)

    assert review["whatYouCanDo"] == texts(["registry_expected", "full_scan"])


def test_list_filters_and_puts_flagged_first(conn, alerts):
    low = alerts.add(NOW - timedelta(hours=3), rule_id="1", level=3)
    medium = alerts.add(NOW - timedelta(hours=2), rule_id="2", level=8)
    hide(conn, low)
    e = explained(conn, LAPTOP, medium)
    save_review(conn, LAPTOP, e["id"], "flagged", now=NOW)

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


# ---- "Looks fine" on the device page ----

def test_quick_hide_needs_no_conclusion_but_other_outcomes_do(conn, alerts):
    alert_id = alerts.add(NOW - timedelta(hours=1))
    first = explain(conn, client(FakeOllama(EXPLANATION)), LAPTOP, alert_id, now=NOW)

    with pytest.raises(ExplainError, match="get a conclusion"):
        save_review(conn, LAPTOP, first["id"], "watching", now=NOW, quick=True)
    review = save_review(conn, LAPTOP, first["id"], "hidden", now=NOW, quick=True)

    assert review["outcome"] == "hidden"
    [entry] = list_reviews(conn, now=NOW)
    assert entry["conclusion"] is None and entry["answers"] is None


@pytest.fixture
def api(tmp_path, conn, monkeypatch):
    from fastapi.testclient import TestClient

    from app import main

    monkeypatch.setattr(main.settings, "database_path", str(tmp_path / "test.db"))
    monkeypatch.setattr(main, "list_devices", lambda: [LAPTOP])
    return main, TestClient(main.app)


def test_looks_fine_route_hides_a_medium_alert(alerts, api, conn, monkeypatch):
    main, http = api
    alert_id = alerts.add(NOW - timedelta(hours=1), rule_id="60122", level=7)
    monkeypatch.setattr(main, "_llama", client(FakeOllama(EXPLANATION)))

    response = http.post("/api/reviews/looks-fine", json={"deviceId": "agent-002", "itemId": alert_id})

    assert response.status_code == 200 and response.json()["outcome"] == "hidden"
    assert conn.execute("SELECT outcome FROM reviews").fetchone()[0] == "hidden"


def test_looks_fine_route_refuses_high_alerts_and_a_missing_ai(alerts, api, monkeypatch):
    main, http = api
    high = alerts.add(NOW - timedelta(hours=1), rule_id="23506", level=13)
    low = alerts.add(NOW - timedelta(hours=1))
    monkeypatch.setattr(main, "_llama", client(FakeOllama(httpx.ConnectError("refused"))))

    refused = http.post("/api/reviews/looks-fine", json={"deviceId": "agent-002", "itemId": high})
    no_ai = http.post("/api/reviews/looks-fine", json={"deviceId": "agent-002", "itemId": low})

    assert refused.status_code == 400 and "full review" in refused.json()["detail"]
    assert no_ai.status_code == 503


def test_looks_fine_hides_a_high_alert_only_when_confirmed(alerts, api, monkeypatch):
    main, http = api
    high = alerts.add(NOW - timedelta(hours=1), rule_id="23506", level=13)
    monkeypatch.setattr(main, "_llama", client(FakeOllama(EXPLANATION)))

    saved = http.post("/api/reviews/looks-fine", json={"deviceId": "agent-002", "itemId": high, "confirmHigh": True})

    assert saved.status_code == 200
    assert saved.json()["outcome"] == "hidden" and saved.json()["severity"] == "high"


def test_looks_fine_after_every_step_is_ticked_is_settled(alerts, api, conn, monkeypatch):
    from app.mitigation import high_items, set_step

    main, http = api
    high = alerts.add(NOW - timedelta(hours=1), rule_id="23506", level=13)
    monkeypatch.setattr(main, "_llama", client(FakeOllama(EXPLANATION)))
    monkeypatch.setattr(main, "_now", lambda: NOW)
    body = {"deviceId": "agent-002", "itemId": high, "confirmHigh": True}

    [item] = high_items(conn, NOW)
    *first, last = [s["id"] for s in item["steps"]]
    for step in first:
        set_step(conn, item["patternKey"], step, True, now=NOW)
    not_yet = http.post("/api/reviews/looks-fine", json=body).json()  # one step still open
    http.delete(f"/api/reviews/{not_yet['id']}")
    set_step(conn, item["patternKey"], last, True, now=NOW)
    settled = http.post("/api/reviews/looks-fine", json=body).json()

    assert not_yet["settled"] is False
    assert settled["settled"] is True and settled["outcome"] == "hidden"


# ---- A device's alert list: time range and severity filter ----

def test_device_alerts_filter_by_range_and_severity(conn, alerts):
    from app.devices import device_alerts

    alerts.add(NOW - timedelta(hours=1), rule_id="60122", level=3)   # low, today
    alerts.add(NOW - timedelta(days=2), rule_id="60123", level=7)    # medium, 2 days ago
    alerts.add(NOW - timedelta(days=10), rule_id="23506", level=13)  # high, 10 days ago

    day = device_alerts(conn, "agent-002", "24h", now=NOW)
    three = device_alerts(conn, "agent-002", "3d", ("high", "medium"), now=NOW)
    month = device_alerts(conn, "agent-002", "30d", ("high",), now=NOW)

    assert day["counts"] == {"low": 1, "medium": 0, "high": 0} and day["total"] == 1
    assert three["counts"] == {"low": 1, "medium": 1, "high": 0}  # counts cover every severity
    assert [a["level"] for a in three["alerts"]] == [7]  # the low one is filtered out
    assert [a["level"] for a in month["alerts"]] == [13] and month["counts"]["low"] == 1
    with pytest.raises(ValueError, match="range"):
        device_alerts(conn, "agent-002", "1y", now=NOW)
    with pytest.raises(ValueError, match="severity"):
        device_alerts(conn, "agent-002", "24h", ("critical",), now=NOW)
