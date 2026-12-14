"""Tests for the Mitigation page backend and for high-severity actions."""

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.db import connect
from app.explain import answer_questions, explain, what_you_can_do
from app.ingester import ingest_once
from app.mitigation import STAGES, STEPS, alarms, high_items, playbook, set_step, technique_url
from app.ollama_client import OllamaClient
from app.recommendations import ACTIONS, HIGH_FIRST, REASSURING, action_ids, default_actions, texts
from app.reviews import save_review

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
LAPTOP = {"id": "agent-002", "name": "dino360ver", "kind": "laptop", "os": "Windows 11"}


def wazuh_ts(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000+0000")


class Alerts:
    """Writes alerts.json lines and ingests them, like the real ingester would."""

    def __init__(self, path, conn) -> None:
        self.path, self.conn, self.n = path, conn, 0
        path.write_bytes(b"")

    def add(self, when: datetime, rule_id: str = "23506", level: int = 13, agent_id: str = "002",
            mitre: dict | None = None) -> str:
        self.n += 1
        rule = {"id": rule_id, "level": level, "description": f"Rule {rule_id}"}
        if mitre:
            rule["mitre"] = mitre
        alert = {"timestamp": wazuh_ts(when + timedelta(seconds=self.n)), "rule": rule,
                 "agent": {"id": agent_id, "name": "dino360ver"}, "data": {}, "id": f"1796.{self.n}"}
        with open(self.path, "ab") as f:
            f.write(json.dumps(alert).encode() + b"\n")
        ingest_once(self.conn, self.path)
        return f"1796.{self.n}"


class FakeOllama:
    def __init__(self, *answers) -> None:
        self.answers = list(answers)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": json.dumps(self.answers.pop(0))}})


EXPLANATION = {"what_happened": "A vulnerable library.", "why_it_matters": "It could be attacked.",
               "possible_reasons": ["Not updated yet"], "questions": ["Did you update it?"]}
CONCLUSION = {"ruled_out": [], "most_likely": "1", "summary": "Not updated yet.", "actions": []}


@pytest.fixture
def conn(tmp_path):
    return connect(tmp_path / "test.db")


@pytest.fixture
def alerts(tmp_path, conn):
    return Alerts(tmp_path / "alerts.json", conn)


def review(conn, alert_id: str, outcome: str, when: datetime) -> None:
    """Explain the alert, answer, and choose an outcome at time `when`."""
    llama = OllamaClient("http://ollama.test", "llama3.2:3b", 5,
                         transport=httpx.MockTransport(FakeOllama(EXPLANATION, CONCLUSION)))
    first = explain(conn, llama, LAPTOP, alert_id, now=when)
    answer_questions(conn, llama, LAPTOP, first["id"], ["no"], now=when)
    save_review(conn, LAPTOP, first["id"], outcome, now=when)


# ---- Option 1: actions for high alerts ----

def test_high_alerts_start_with_containment_and_never_say_no_action():
    for rule_id in ["752", "60642", "204", "99999"]:
        ids = action_ids(rule_id, "high")
        assert ids[:3] == HIGH_FIRST, rule_id
        assert not REASSURING & set(ids), rule_id
        assert default_actions(rule_id, "high") == texts(HIGH_FIRST)


def test_low_and_medium_alerts_keep_their_rule_actions():
    assert action_ids("752", "low") == action_ids("752", "medium") == action_ids("752")
    assert "no_action" in action_ids("752", "medium")


def test_a_saved_reassuring_choice_is_not_shown_for_a_high_alert():
    actions, basis = what_you_can_do("752", {"actions": ["no_action", "check_apps"]}, "high")

    assert actions == texts([*HIGH_FIRST, "check_apps"]) and basis == "answers"
    assert ACTIONS["no_action"] not in actions


def test_containment_stays_first_for_a_high_alert_after_the_answers():
    actions, _ = what_you_can_do("99999", {"actions": ["ask_technical"]}, "high")

    assert actions == texts([*HIGH_FIRST, "ask_technical"])
    medium, _ = what_you_can_do("99999", {"actions": ["ask_technical"]}, "medium")
    assert medium == texts(["ask_technical"])  # medium alerts: only what the AI chose


# ---- Options 2 and 3: the playbook ----

def test_playbook_without_mitre_uses_the_rule_and_is_staged():
    steps = playbook("23506", [])

    assert steps == ["disconnect", "passwords", "full_scan", "update", "remove_unused", "get_help"]
    stages = [STEPS[s].stage for s in steps]
    assert stages == sorted(stages, key=STAGES.index)  # contain, then check, then recover


def test_playbook_uses_mitre_tactics_without_repeats():
    steps = playbook("752", ["Defense Evasion", "Impact"])

    assert steps == ["disconnect", "passwords", "check_protection", "full_scan", "backup", "get_help"]


def test_unknown_rule_without_mitre_gets_default_checks():
    assert playbook("99999", []) == ["disconnect", "passwords", "full_scan", "check_startup", "get_help"]


def test_every_step_names_a_source():
    for step_id, step in STEPS.items():
        assert step.stage in STAGES, step_id
        assert step.source, step_id
        if step.source.startswith("MITRE ATT&CK M"):
            assert step.url == f"https://attack.mitre.org/mitigations/{step.source.split()[2]}/"


def test_technique_url_handles_sub_techniques():
    assert technique_url("T1112") == "https://attack.mitre.org/techniques/T1112/"
    assert technique_url("T1565.001") == "https://attack.mitre.org/techniques/T1565/001/"


# ---- Items on the Mitigation page ----

def test_high_alerts_of_the_last_7_days_are_grouped_by_device_and_rule(conn, alerts):
    alerts.add(NOW - timedelta(hours=2))
    latest = alerts.add(NOW - timedelta(hours=1))
    alerts.add(NOW - timedelta(days=8))  # too old
    alerts.add(NOW - timedelta(hours=1), rule_id="752", level=5)  # not high
    alerts.add(NOW - timedelta(hours=3), rule_id="204", level=12, agent_id="001")

    items = high_items(conn, NOW)

    assert [(i["deviceId"], i["ruleId"]) for i in items] == [("agent-002", "23506"), ("agent-001", "204")]
    first = items[0]
    assert first["count"] == 2 and first["itemId"] == latest
    assert first["deviceName"] == "dino360ver" and first["severity"] == "high"
    assert first["reviewed"] is False and first["review"] is None
    assert first["progress"] == {"done": 0, "total": len(first["steps"])}


def test_mitre_techniques_come_with_links(conn, alerts):
    alerts.add(NOW - timedelta(hours=1), rule_id="100", level=12,
               mitre={"id": ["T1565.001"], "tactic": ["Impact"], "technique": ["Stored Data Manipulation"]})

    [item] = high_items(conn, NOW)

    assert item["mitre"]["tactics"] == ["Impact"]
    assert item["mitre"]["techniques"] == [{"id": "T1565.001", "name": "Stored Data Manipulation",
                                            "url": "https://attack.mitre.org/techniques/T1565/001/"}]
    assert [s["id"] for s in item["steps"]] == playbook("100", ["Impact"])


def test_keep_watching_stops_the_alarm_until_a_new_high_alert_arrives(conn, alerts):
    first = alerts.add(NOW - timedelta(hours=2))
    assert len(alarms(high_items(conn, NOW))) == 1

    review(conn, first, "watching", NOW - timedelta(hours=1))
    assert alarms(high_items(conn, NOW)) == []
    [item] = high_items(conn, NOW)
    assert item["review"]["outcome"] == "watching" and item["alarm"] is False

    alerts.add(NOW - timedelta(minutes=10))  # a new high alert after the review
    assert len(alarms(high_items(conn, NOW))) == 1


def test_looks_fine_leaves_the_page(conn, alerts):
    first = alerts.add(NOW - timedelta(hours=2))

    review(conn, first, "hidden", NOW - timedelta(hours=1))

    assert high_items(conn, NOW) == []  # it is on the Reviewed page instead


def test_keep_watching_stays_30_days_after_the_last_action(conn, alerts):
    first = alerts.add(NOW - timedelta(days=10))
    assert high_items(conn, NOW) == []  # not reviewed and over 7 days old

    review(conn, first, "watching", NOW - timedelta(days=9))
    assert len(high_items(conn, NOW)) == 1  # 9 days after the review
    assert high_items(conn, NOW + timedelta(days=22)) == []  # 31 days after it

    set_step(conn, "wazuh:002:23506", "update", True, now=NOW + timedelta(days=10))  # a later action
    assert len(high_items(conn, NOW + timedelta(days=22))) == 1


def test_worried_keeps_the_alarm_until_every_step_is_ticked(conn, alerts):
    first = alerts.add(NOW - timedelta(hours=2))
    review(conn, first, "flagged", NOW - timedelta(hours=1))
    [item] = high_items(conn, NOW)
    *most, last = [s["id"] for s in item["steps"]]

    for step in most:
        set_step(conn, item["patternKey"], step, True, now=NOW)
    assert len(alarms(high_items(conn, NOW))) == 1

    set_step(conn, item["patternKey"], last, True, now=NOW)
    [item] = high_items(conn, NOW)
    assert item["alarm"] is False and item["progress"]["done"] == item["progress"]["total"]
    assert high_items(conn, NOW + timedelta(days=60)) == []  # then kept 30 days, like Keep watching

    set_step(conn, item["patternKey"], last, False, now=NOW)  # unticked: the alarm is back
    assert len(alarms(high_items(conn, NOW + timedelta(days=60)))) == 1


def test_newest_first_whatever_the_review(conn, alerts):
    watched = alerts.add(NOW - timedelta(hours=1), rule_id="101", level=12)
    flagged = alerts.add(NOW - timedelta(hours=3), rule_id="102", level=12)
    alerts.add(NOW - timedelta(hours=5), rule_id="103", level=12)
    review(conn, watched, "watching", NOW - timedelta(minutes=30))
    review(conn, flagged, "flagged", NOW - timedelta(minutes=30))

    assert [i["ruleId"] for i in high_items(conn, NOW)] == ["101", "102", "103"]


def test_checklist_progress(conn, alerts):
    alerts.add(NOW - timedelta(hours=1))
    key = "wazuh:002:23506"

    set_step(conn, key, "update", True, now=NOW)
    set_step(conn, key, "full_scan", True, now=NOW)
    set_step(conn, key, "full_scan", True, now=NOW)  # ticking twice changes nothing
    set_step(conn, key, "update", False, now=NOW)

    [item] = high_items(conn, NOW)
    assert [s["id"] for s in item["steps"] if s["done"]] == ["full_scan"]
    assert item["progress"] == {"done": 1, "total": 6}
    with pytest.raises(ValueError, match="Unknown step"):
        set_step(conn, key, "format_disk", True)


def test_activity_and_timeline_around_the_alert(conn, alerts):
    alerts.add(NOW - timedelta(minutes=20))
    alerts.add(NOW - timedelta(minutes=50), rule_id="752", level=5)
    alerts.add(NOW - timedelta(hours=3), rule_id="61104", level=3)  # outside the hour around it
    alerts.add(NOW - timedelta(minutes=5), rule_id="752", level=5, agent_id="001")  # other device

    [item] = high_items(conn, NOW)

    assert item["activity"] == {"alertsLastHour": 2, "sameAlertLastHour": 1}
    assert [t["ruleId"] for t in item["timeline"]] == ["23506", "752"]


# ---- Every source follows the same rules: Headwind posture and DNS events ----

def add_posture(conn, when: datetime, event_type: str = "app_installed_malicious", rule_id: str = "100150",
                level: int = 12, severity: str = "high") -> int:
    with conn:
        cur = conn.execute(
            "INSERT INTO posture_events (device_number, event_type, rule_id, level, severity, timestamp, summary) "
            "VALUES ('android-vm-01', ?, ?, ?, ?, ?, 'Malicious app installed: com.metasploit.stage')",
            (event_type, rule_id, level, severity, when.isoformat()))
    return cur.lastrowid


def test_a_high_posture_event_raises_the_alarm_with_android_steps(conn):
    event_id = add_posture(conn, NOW - timedelta(hours=1))
    add_posture(conn, NOW, "app_installed", "100101", 5, "low")  # not high: not on the page

    [item] = high_items(conn, NOW)

    assert item["deviceId"] == "hw-android-vm-01" and item["source"] == "Headwind MDM"
    assert item["patternKey"] == f"headwind:android-vm-01:{event_id}" and item["itemId"] == str(event_id)
    assert item["alarm"] and not item["reviewed"]
    steps = [s["id"] for s in item["steps"]]
    assert steps[:3] == ["disconnect", "passwords", "uninstall_app"] and "full_scan" not in steps
    assert [a["deviceId"] for a in alarms([item])] == ["hw-android-vm-01"]
    assert len(item["timeline"]) == 2  # the low event an hour later is related activity


def test_a_high_posture_event_follows_the_review_rules(conn):
    event_id = add_posture(conn, NOW - timedelta(hours=1))
    key = f"headwind:android-vm-01:{event_id}"
    with conn:  # a stored explanation and a "Keep watching" review, as the Explain panel would save them
        conn.execute("INSERT INTO explanations (id, cache_key, device_id, item_id, model, created_at, explanation_json) "
                     "VALUES (1, ?, 'hw-android-vm-01', ?, 'llama3.2:3b', ?, '{}')", (key, str(event_id), NOW.isoformat()))
        conn.execute("INSERT INTO reviews (pattern_key, device_id, device_name, explanation_id, outcome, reviewed_at) "
                     "VALUES (?, 'hw-android-vm-01', 'android-vm-01', 1, 'watching', ?)", (key, NOW.isoformat()))
    [watched] = high_items(conn, NOW)
    with conn:
        conn.execute("UPDATE reviews SET outcome = 'hidden'")

    assert watched["reviewed"] and not watched["alarm"]  # keep watching: shown, no alarm
    assert high_items(conn, NOW) == []  # looks fine: on the Reviewed page only


def test_a_high_dns_event_is_on_the_page_under_its_dns_id(conn):
    with conn:
        conn.execute("INSERT INTO dns_clients (address, name, first_seen, last_seen) "
                     "VALUES ('100.70.101.33', 'phone', ?, ?)", (NOW.isoformat(), NOW.isoformat()))
        conn.execute("INSERT INTO dns_events (client_address, event_type, rule_id, level, severity, timestamp, summary) "
                     "VALUES ('100.70.101.33', 'dns_blocked_threat', '100210', 12, 'high', ?, 'Blocked: evil.test')",
                     ((NOW - timedelta(minutes=5)).isoformat(),))

    [item] = high_items(conn, NOW)

    assert (item["deviceId"], item["deviceName"], item["source"]) == ("dns-100.70.101.33", "phone", "DNS filter")
    assert item["alarm"] and "dns_filter" in [s["id"] for s in item["steps"]]
    assert item["activity"] == {"alertsLastHour": 1, "sameAlertLastHour": 1}
