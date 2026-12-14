"""Which Wazuh alerts belong together: one line on the device page, one explanation, one review.

Most alerts are grouped by rule: one group per device and rule, "wazuh:002:60122".

Vulnerability alerts are grouped by the vulnerable software instead: one group
per device, package and version, "vuln:002:pillow@12.2.0", whatever each CVE's
severity. Wazuh files CVEs under four rules by severity (23503-23506), and each
of those rules covers every package; grouping by rule would split one package
over four lines and, when hidden, hide every other package's CVEs too.

Wazuh re-reports the CVEs it already knows on every scan, so for a package
group "new" means a CVE not seen before, not a new alert (see `newest_news`).

The package name, version and CVE come from the device, so they are untrusted:
they are capped and used only as data (keys, SQL parameters, the AI's data
block, plain text on screen), never in an instruction to the AI.
"""

import json
import sqlite3

from app.severity import severity_from_level

MAX_NAME = 100  # characters of a package name or version
MAX_CVE = 40


def group_of(agent_id: str, rule_id: str, raw: dict) -> tuple[str, str | None]:
    """The group key of one alert, and its CVE id for a vulnerability alert (else None)."""
    vulnerability = (raw.get("data") or {}).get("vulnerability") or {}
    name, version = package_of(raw)
    if name and vulnerability.get("status") != "Solved":
        cve = vulnerability.get("cve")
        return f"vuln:{agent_id}:{name}@{version}", cve[:MAX_CVE] if isinstance(cve, str) else None
    return f"wazuh:{agent_id}:{rule_id}", None


def package_of(raw: dict) -> tuple[str | None, str]:
    """The vulnerable package's name and version in an alert, capped; (None, "") if it has none."""
    package = ((raw.get("data") or {}).get("vulnerability") or {}).get("package") or {}
    name, version = package.get("name"), package.get("version")
    if not isinstance(name, str) or not name.strip():
        return None, ""
    version = version.strip()[:MAX_NAME] if isinstance(version, str) and version.strip() else "unknown version"
    return name.strip()[:MAX_NAME], version


def is_package_group(key: str) -> bool:
    return key.startswith("vuln:")


def is_alert_group(key: str) -> bool:
    """A group of Wazuh alerts (by rule or by package), not a posture or DNS event."""
    return key.startswith(("wazuh:", "vuln:"))


def package_summary(conn: sqlite3.Connection, key: str) -> dict:
    """A package group's name, version, and its distinct CVEs by severity (from each CVE's rule level)."""
    raw = conn.execute("SELECT raw_json FROM alerts WHERE group_key = ? ORDER BY timestamp DESC LIMIT 1",
                       (key,)).fetchone()["raw_json"]
    name, version = package_of(json.loads(raw))
    counts = {"high": 0, "medium": 0, "low": 0}
    for (level,) in conn.execute("SELECT MAX(rule_level) FROM alerts WHERE group_key = ? GROUP BY cve", (key,)):
        counts[severity_from_level(level)] += 1
    return {"package": name, "version": version, "total": sum(counts.values()), **counts}


def group_title(summary: dict) -> str:
    """ "pillow 12.2.0: 55 known vulnerabilities" """
    total = summary["total"]
    return f"{summary['package']} {summary['version']}: {total} known vulnerabilit{'y' if total == 1 else 'ies'}"


def newest_news(conn: sqlite3.Connection, key: str, min_level: int = 0) -> str | None:
    """When the group last had news at `min_level` or above: its newest alert, or for a package
    group the first sighting of its newest CVE (a re-reported CVE is not news)."""
    if is_package_group(key):
        return conn.execute(
            "SELECT MAX(first) FROM (SELECT MIN(timestamp) AS first FROM alerts "
            "WHERE group_key = ? AND rule_level >= ? GROUP BY cve)", (key, min_level)).fetchone()[0]
    return conn.execute("SELECT MAX(timestamp) FROM alerts WHERE group_key = ? AND rule_level >= ?",
                        (key, min_level)).fetchone()[0]


def fill_group_keys(conn: sqlite3.Connection) -> None:
    """Give alerts stored before grouping existed their group key and CVE."""
    rows = conn.execute("SELECT id, agent_id, rule_id, raw_json FROM alerts WHERE group_key IS NULL").fetchall()
    if rows:
        with conn:
            conn.executemany("UPDATE alerts SET group_key = ?, cve = ? WHERE id = ?",
                             [(*group_of(r["agent_id"], r["rule_id"], json.loads(r["raw_json"])), r["id"])
                              for r in rows])
