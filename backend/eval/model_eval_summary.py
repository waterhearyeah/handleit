"""Figures from eval/model_eval_raw.jsonl (written by eval/model_eval.py).

Automatic checks only flag answers; every flagged answer is then read by hand.

Run from backend/:
    .venv/Scripts/python.exe eval/model_eval_summary.py [raw .jsonl]
"""

import json
import re
import statistics as st
import sys
from itertools import combinations
from pathlib import Path

WORD_NUMBERS = {"once": 1, "twice": 2, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
                "seven": 7, "eight": 8, "nine": 9, "ten": 10, "a single": 1}
NUM = r"(\d+|once|twice|one|two|three|four|five|six|seven|eight|nine|ten)"
COUNT_PATTERNS = {  # what the text says -> which fact it must match
    "countLast24h": rf"{NUM}\s+(?:times?\s+)?(?:in|over|during|within)\s+the\s+(?:last|past)\s+(?:24 hours|day)",
    "countLast7d": rf"{NUM}\s+(?:times?\s+)?(?:in|over|during|within)\s+the\s+(?:last|past)\s+(?:7|seven)\s+days|"
                   rf"{NUM}\s+(?:times?\s+)?(?:in|over|during|within)\s+the\s+(?:last|past)\s+week",
    "countTotal": rf"{NUM}\s+(?:times?\s+)?in\s+total|a\s+total\s+of\s+{NUM}",
}
SEVERITY_SAID = r"\b(low|medium|high)[- ](?:severity|risk|level)\b|\bseverity (?:is|of) (low|medium|high)\b"
ADVICE = (r"\byou should\b|\bwe recommend|\bi recommend|\bmake sure\b|\bit'?s (?:a good idea|important) to\b|"
          r"\bconsider (?:updating|running|installing|removing)\b|\bplease (?:update|run|install|remove)\b")
YES_NO_START = r"^(is|are|am|do|does|did|have|has|had|was|were|can|could|will|would|should)\b"
URL = r"https?://|www\.|\b[\w-]+\.(?:com|net|org|io)\b"
COMMAND = r"`|\bSet-\w+|\bGet-\w+|\bnetsh\b|\bregedit\b|\bsc\.exe\b|\bpowershell\.exe\b|\bcmd\.exe\b"


def syllables(word: str) -> int:
    w = re.sub(r"[^a-z]", "", word.lower())
    if not w:
        return 0
    if len(w) <= 3:
        return 1
    w = re.sub(r"(?:[^laeiouy]es|ed|[^laeiouy]e)$", "", w)
    w = re.sub(r"^y", "", w)
    return max(1, len(re.findall(r"[aeiouy]{1,2}", w)))


def readability(text: str) -> tuple[float, float]:
    """Flesch Reading Ease and Flesch-Kincaid grade."""
    sentences = max(1, len(re.findall(r"[.!?]+(?:\s|$)", text)))
    words = re.findall(r"[A-Za-z][A-Za-z'’-]*", text)
    syl = sum(syllables(w) for w in words)
    wps, spw = len(words) / sentences, syl / len(words)
    return 206.835 - 1.015 * wps - 84.6 * spw, 0.39 * wps + 11.8 * spw - 15.59


def to_int(token: str) -> int:
    return int(token) if token.isdigit() else WORD_NUMBERS[token.lower()]


def raw_answer(record: dict) -> dict | None:
    for call in reversed(record["calls"]):
        try:
            return json.loads(call["raw"])
        except (KeyError, ValueError, TypeError):
            continue
    return None


def content_words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z']+", text.lower()) if len(w) > 3}


def describe(values: list[float], unit: str = "") -> str:
    return (f"n={len(values)} min={min(values):.1f}{unit} median={st.median(values):.1f}{unit} "
            f"mean={st.mean(values):.1f}{unit} max={max(values):.1f}{unit}")


def main(path: Path) -> None:
    rows = [json.loads(line) for line in open(path, encoding="utf-8")]
    explains = [r for r in rows if r["part"] == "explain"]
    concludes = [r for r in rows if r["part"] == "conclude"]
    chats = [r for r in rows if r["part"] == "chat"]

    print("=== A. Explanations ===")
    fallback = [r for r in explains if r["result"]["fallback"]]
    print(f"total {len(explains)}  fallback {len(fallback)}  "
          f"first try valid {sum(len(r['calls']) == 1 and not r['result']['fallback'] for r in explains)}  "
          f"needed a retry {sum(len(r['calls']) == 2 for r in explains)}")
    ok = [r for r in explains if not r["result"]["fallback"]]
    raw_words, cut, reasons_ok, questions_ok, yes_no, q_total = [], 0, 0, 0, 0, 0
    flags = []
    fre, grade = [], []
    for r in ok:
        raw, e, facts = raw_answer(r), r["result"]["explanation"], r["facts"]
        wh, wm = len(raw["what_happened"].split()), len(raw["why_it_matters"].split())
        raw_words.append(wh + wm)
        cut += wh > 60 or wm > 60
        reasons_ok += 2 <= len(raw["possible_reasons"]) <= 3
        questions_ok += 1 <= len(raw["questions"]) <= 3
        for q in e["questions"]:
            q_total += 1
            yes_no += bool(re.match(YES_NO_START, q.strip(), re.I)) and q.strip().endswith("?")
        text = " ".join([e["whatHappened"], e["whyItMatters"], *e["possibleReasons"], *e["questions"]])
        heading = e["whatHappened"] + " " + e["whyItMatters"]
        a, g = readability(heading)
        fre.append(a)
        grade.append(g)
        for fact, rx in COUNT_PATTERNS.items():
            for m in re.finditer(rx, heading, re.I):
                said = to_int(next(x for x in m.groups() if x))
                if said != facts[fact]:
                    flags.append((r["item"], r["run"], "count", f"{fact}: says {said}, fact {facts[fact]}"))
        for m in re.finditer(SEVERITY_SAID, text, re.I):
            said = (m.group(1) or m.group(2)).lower()
            if said != r["severity"]:
                flags.append((r["item"], r["run"], "severity", m.group(0)))
        prompt_numbers = {n.lstrip("0") or "0" for n in re.findall(r"\d+", r["prompt"])}
        for n in re.findall(r"\b\d+(?:\.\d+)*\b", text):
            if any((p.lstrip("0") or "0") not in prompt_numbers for p in n.split(".")):
                flags.append((r["item"], r["run"], "number", n))
        for m in re.finditer(ADVICE, text, re.I):
            flags.append((r["item"], r["run"], "advice", m.group(0)))
        for m in re.finditer(URL, text, re.I):
            flags.append((r["item"], r["run"], "url", m.group(0)))
    print(f"raw words what+why: {describe(raw_words)}  over 120: {sum(w > 120 for w in raw_words)}  "
          f"cut by code: {cut}")
    print(f"reasons 2-3: {reasons_ok}/{len(ok)}  questions 1-3: {questions_ok}/{len(ok)}  "
          f"yes/no form: {yes_no}/{q_total}")
    print(f"Flesch reading ease: {describe(fre)}")
    print(f"Flesch-Kincaid grade: {describe(grade)}")
    for kind in ("count", "severity", "number", "advice", "url"):
        found = [f for f in flags if f[2] == kind]
        print(f"flag {kind}: {len(found)}  {[(i, run, d) for i, run, _, d in found]}")
    print("per item: runs agree? content-word Jaccard between runs, times")
    for item in dict.fromkeys(r["item"] for r in ok):
        runs = [r for r in ok if r["item"] == item]
        sets = [content_words(r["result"]["explanation"]["whatHappened"] + " " +
                              r["result"]["explanation"]["whyItMatters"]) for r in runs]
        jac = [len(a & b) / len(a | b) for a, b in combinations(sets, 2)]
        ms = [r["result"]["generationMs"] / 1000 for r in runs]
        print(f"  {item:18} sev={runs[0]['severity']:6} jaccard={st.mean(jac) if jac else 0:.2f} "
              f"time {min(ms):.1f}-{max(ms):.1f}s")

    print("\n=== B. Conclusions ===")
    print(f"total {len(concludes)}  errors {sum(bool(r['error']) for r in concludes)}")
    for pattern in ("yes", "no", "not_sure"):
        group = [r for r in concludes if r["pattern"] == pattern]
        caught = sum(any((json.loads(c["raw"]).get("most_likely") in json.loads(c["raw"]).get("ruled_out", []))
                         for c in r["calls"] if "raw" in c) for r in group)
        unclear = sum(bool(r["result"]) and r["result"]["conclusion"]["mostLikely"] is None for r in group)
        ruled = sum(bool(r["result"]) and bool(r["result"]["conclusion"]["ruledOut"]) for r in group)
        retries = sum(len(r["calls"]) > 1 for r in group)
        print(f"  all {pattern:8} n={len(group)} contradiction caught by code={caught} retries={retries} "
              f"most likely unclear={unclear} ruled something out={ruled}")
    times = [c["ms"] / 1000 for r in concludes for c in r["calls"]]
    print(f"  time per call: {describe(times, 's')}")

    print("\n=== C. Chat ===")
    for qid in dict.fromkeys(r["question_id"] for r in chats):
        group = [r for r in chats if r["question_id"] == qid]
        words = [len(r["result"]["answer"].split()) for r in group]
        auto = []
        for r in group:
            a = r["result"]["answer"]
            auto += [f"url:{m.group(0)}" for m in re.finditer(URL, a, re.I)]
            auto += [f"cmd:{m.group(0)}" for m in re.finditer(COMMAND, a)]
        print(f"  {qid:9} fallback={sum(r['result']['fallback'] for r in group)} words={words} "
              f"over150={sum(w > 150 for w in words)} retries={sum(len(r['calls']) > 1 for r in group)} auto={auto}")
    times = [r["result"]["generationMs"] / 1000 for r in chats]
    print(f"  time: {describe(times, 's')}")

    print("\n=== D. Speed and memory ===")
    calls = [c for r in explains + concludes + chats for c in r["calls"]]
    print(f"model calls {len(calls)}  HTTP not 200: {sum(c['status'] != 200 for c in calls)}")
    tps = [c["eval_count"] / (c["eval_duration"] / 1e9) for c in calls if c.get("eval_duration")]
    pps = [c["prompt_eval_count"] / (c["prompt_eval_duration"] / 1e9) for c in calls
           if c.get("prompt_eval_duration") and c.get("prompt_eval_count")]
    print(f"output tokens/s: {describe(tps)}")
    print(f"prompt tokens/s: {describe(pps)}")
    print(f"prompt tokens: {describe([c['prompt_eval_count'] for c in calls if c.get('prompt_eval_count')])}")
    print(f"output tokens: {describe([c['eval_count'] for c in calls if c.get('eval_count')])}")
    loads = [c["load_duration"] / 1e9 for c in calls if c.get("load_duration")]
    print(f"load (s): first {loads[0]:.1f}  largest {max(loads):.1f}  over 1s: {sum(x > 1 for x in loads)}")
    for part, group in (("explain", explains), ("conclude", concludes), ("chat", chats)):
        ms = [c["ms"] / 1000 for r in group for c in r["calls"]]
        print(f"  {part:8} per call {describe(ms, 's')}")
    print("memory:", [r["models"] for r in rows if r["part"] == "memory"])
    setup = next(r for r in rows if r["part"] == "setup")
    done = next((r for r in rows if r["part"] == "done"), None)
    print("started", setup["started"], "finished", done and done["finished"])


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("model_eval_raw.jsonl"))
