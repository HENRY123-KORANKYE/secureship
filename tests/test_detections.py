from pathlib import Path

from detections.detector import load_rules, run

LOGS = Path(__file__).parent.parent / "detections" / "sample_logs"


def ids(alerts):
    return {a["rule_id"] for a in alerts}


def test_all_rules_load_and_have_attack_tags():
    rules = load_rules()
    assert set(rules) == {"SS-001", "SS-002", "SS-003", "SS-004"}
    for r in rules.values():
        assert any(t.startswith("attack.t") for t in r["tags"]), r["id"]


def test_attack_log_triggers_every_rule():
    with open(LOGS / "attack.jsonl") as fh:
        alerts = run(fh)
    assert ids(alerts) == {"SS-001", "SS-002", "SS-003", "SS-004"}


def test_bruteforce_details():
    with open(LOGS / "attack.jsonl") as fh:
        alerts = run(fh)
    bf = [a for a in alerts if a["rule_id"] == "SS-001"]
    assert len(bf) == 1
    assert bf[0]["src_ip"] == "203.0.113.50"


def test_benign_log_is_quiet():
    with open(LOGS / "benign.jsonl") as fh:
        assert run(fh) == []


def test_malformed_lines_do_not_crash():
    assert run(["garbage", "", '{"no": "ts"}']) == []
