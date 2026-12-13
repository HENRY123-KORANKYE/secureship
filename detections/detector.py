"""Tiny detection engine for SecureShip's JSON security logs.

Reads newline-delimited JSON events and applies stateful detections mapped to
MITRE ATT&CK. Rules are defined in detections/sigma/*.yml (Sigma-style metadata);
the thresholds and logic live here so they are unit-testable.

Usage:
    python -m detections.detector detections/sample_logs/attack.jsonl
"""
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

RULES_DIR = Path(__file__).parent / "sigma"


def parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def load_rules() -> dict:
    rules = {}
    for path in sorted(RULES_DIR.glob("*.yml")):
        doc = yaml.safe_load(path.read_text())
        rules[doc["id"]] = doc
    return rules


def read_events(lines):
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
            ev["_ts"] = parse_ts(ev["ts"])
            yield ev
        except (json.JSONDecodeError, KeyError, ValueError):
            continue  # malformed lines are skipped, not fatal


def _alert(rule, **ctx):
    return {
        "rule_id": rule["id"],
        "title": rule["title"],
        "level": rule["level"],
        "attack": rule.get("tags", []),
        **ctx,
    }


def detect_bruteforce(events, rule):
    """T1110.001: N+ failed logins from one IP inside the window."""
    threshold = rule["threshold"]
    window = timedelta(seconds=rule["window_seconds"])
    seen = defaultdict(list)
    alerts, fired = [], set()
    for ev in events:
        if ev["event"] != "login_failure":
            continue
        times = seen[ev["src_ip"]]
        times.append(ev["_ts"])
        while times and times[0] < ev["_ts"] - window:
            times.pop(0)
        if len(times) >= threshold and ev["src_ip"] not in fired:
            fired.add(ev["src_ip"])
            alerts.append(_alert(rule, src_ip=ev["src_ip"], count=len(times), first_seen=times[0].isoformat()))
    return alerts


def detect_password_spray(events, rule):
    """T1110.003: one IP failing against many distinct usernames."""
    threshold = rule["distinct_users"]
    window = timedelta(seconds=rule["window_seconds"])
    seen = defaultdict(list)
    alerts, fired = [], set()
    for ev in events:
        if ev["event"] != "login_failure":
            continue
        entries = seen[ev["src_ip"]]
        entries.append((ev["_ts"], ev.get("user")))
        entries[:] = [e for e in entries if e[0] >= ev["_ts"] - window]
        distinct = {u for _, u in entries}
        if len(distinct) >= threshold and ev["src_ip"] not in fired:
            fired.add(ev["src_ip"])
            alerts.append(_alert(rule, src_ip=ev["src_ip"], distinct_users=len(distinct)))
    return alerts


def detect_success_after_failures(events, rule):
    """T1078: a successful login shortly after a burst of failures for that user (possible compromise)."""
    threshold = rule["min_failures"]
    window = timedelta(seconds=rule["window_seconds"])
    fails = defaultdict(list)
    alerts = []
    for ev in events:
        user = ev.get("user")
        if ev["event"] == "login_failure":
            fails[user].append(ev["_ts"])
        elif ev["event"] == "login_success":
            recent = [t for t in fails[user] if t >= ev["_ts"] - window]
            if len(recent) >= threshold:
                alerts.append(_alert(rule, user=user, src_ip=ev["src_ip"], prior_failures=len(recent)))
            fails[user] = []
    return alerts


def detect_idor(events, rule):
    """T1190 / OWASP API1: object-level authorisation failures."""
    threshold = rule["threshold"]
    counts = defaultdict(int)
    alerts, fired = [], set()
    for ev in events:
        if ev["event"] == "idor_attempt":
            counts[ev.get("user")] += 1
            if counts[ev.get("user")] >= threshold and ev.get("user") not in fired:
                fired.add(ev.get("user"))
                alerts.append(_alert(rule, user=ev.get("user"), count=counts[ev.get("user")]))
    return alerts


DETECTORS = {
    "SS-001": detect_bruteforce,
    "SS-002": detect_password_spray,
    "SS-003": detect_success_after_failures,
    "SS-004": detect_idor,
}


def run(lines):
    rules = load_rules()
    events = list(read_events(lines))
    alerts = []
    for rule_id, fn in DETECTORS.items():
        alerts.extend(fn(events, rules[rule_id]))
    return alerts


def main(argv):
    if len(argv) != 2:
        print("usage: python -m detections.detector <logfile.jsonl>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        alerts = run(fh)
    for a in alerts:
        print(json.dumps(a, sort_keys=True))
    print(f"# {len(alerts)} alert(s)", file=sys.stderr)
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
