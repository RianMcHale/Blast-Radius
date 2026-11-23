"""Tests for M5 issue 5.3: decisions saved to a log and listed after a restart (FR-16)."""

import json
from datetime import datetime, timezone

import pytest

from blast_radius.audit import LogError, append_decisions, last_record, main, read_log
from blast_radius.checks import DecisionError
from blast_radius.decide import main as decide_main
from blast_radius.engine import decide
from blast_radius.policy import load_policy

AT = datetime(2026, 11, 23, 0, 0, 0, tzinfo=timezone.utc)
POLICY = load_policy()


def ev(indicator="1.2.3.4", source="threatfox", confidence=95):
    return {"evidence_id": f"{source}:{indicator}", "source": source, "indicator": indicator,
            "indicator_type": "ip", "verdict": "malicious", "confidence": confidence,
            "observed_at": "2026-11-22T00:00:00Z", "threat_type": None, "malware": None,
            "raw_ref": {"file": f"data/raw/{source}/x.txt", "row": 3}}


def decisions(n, start=1):
    return [decide("ip", f"10.0.0.{i}", [ev(f"10.0.0.{i}")], AT, POLICY) for i in range(start, start + n)]


def test_saved_decisions_get_sequence_from_1(tmp_path):
    log = tmp_path / "decisions.jsonl"
    assert append_decisions(decisions(3), POLICY, log) == 3
    assert [d["sequence"] for _, d in read_log(log)] == [1, 2, 3]


def test_decisions_survive_a_restart(tmp_path):
    # "restart": a second append opens the file again and carries on numbering
    log = tmp_path / "decisions.jsonl"
    append_decisions(decisions(2), POLICY, log)
    append_decisions(decisions(2, start=3), POLICY, log)
    saved = [d for _, d in read_log(log)]
    assert [d["sequence"] for d in saved] == [1, 2, 3, 4]
    assert saved[3]["indicator"] == "10.0.0.4"
    assert last_record(log)["sequence"] == 4


def test_saved_record_keeps_policy_evidence_and_expiry(tmp_path):
    log = tmp_path / "decisions.jsonl"
    append_decisions(decisions(1), POLICY, log)
    d = last_record(log)
    assert d["policy"]["version"] == "0.1.0" and d["policy"]["sha256"] == POLICY["sha256"]
    assert d["evidence"][0]["raw_ref"] == {"file": "data/raw/threatfox/x.txt", "row": 3}
    assert d["expires_at"] == "2026-11-30T00:00:00Z"


def test_invalid_decision_is_not_saved(tmp_path):
    log = tmp_path / "decisions.jsonl"
    bad = decisions(1)[0]
    bad["expires_at"] = bad["decided_at"]
    with pytest.raises(DecisionError):
        append_decisions([bad], POLICY, log)
    assert list(read_log(log)) == []


def test_log_with_broken_last_line_refuses_append(tmp_path):
    log = tmp_path / "decisions.jsonl"
    append_decisions(decisions(1), POLICY, log)
    with log.open("a", encoding="utf-8") as fh:
        fh.write('{"sequence": 2, "half a reco')
    with pytest.raises(LogError, match="last line"):
        append_decisions(decisions(1, start=2), POLICY, log)


def test_log_is_one_canonical_json_object_per_line(tmp_path):
    log = tmp_path / "decisions.jsonl"
    append_decisions(decisions(2), POLICY, log)
    for line in log.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        assert line == json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# --- command line -------------------------------------------------------------

def write_evidence(tmp_path):
    path = tmp_path / "evidence.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in [ev(), ev("5.6.7.8", confidence=20)]))
    return path


def test_decide_save_then_list(tmp_path, capsys):
    evidence, log = write_evidence(tmp_path), tmp_path / "log.jsonl"
    base = ["--at", "2026-11-23T00:00:00Z", "--evidence", str(evidence), "--log", str(log), "--save"]
    assert decide_main(["1.2.3.4", *base]) == 0
    assert decide_main(["--all", "--out", str(tmp_path / "p.jsonl"), *base]) == 0
    capsys.readouterr()
    assert main(["--log", str(log), "list"]) == 0
    out = capsys.readouterr().out
    assert "3 decision(s)" in out and "block" in out
    assert main(["--log", str(log), "list", "--indicator", "5.6.7.8"]) == 0
    assert "1 decision(s)" in capsys.readouterr().out
    assert main(["--log", str(log), "show", "2"]) == 0
    assert json.loads(capsys.readouterr().out)["sequence"] == 2


def test_list_with_no_log(tmp_path, capsys):
    assert main(["--log", str(tmp_path / "none.jsonl"), "list"]) == 0
    assert "no decisions saved yet" in capsys.readouterr().out
