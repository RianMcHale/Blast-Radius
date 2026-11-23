"""Tests for M4: scoring, thresholds, staleness, conflicts and explanations.

Each safety-rule test names the rule it checks (these become the L1 checks in M6).
Run from the repo root:  python -m pytest
"""

import json
from datetime import datetime, timezone

import pytest

from blast_radius.decide import find_evidence, guess_type, main, normalise_input
from blast_radius.engine import action_for, combine, decide, freshness
from blast_radius.policy import load_policy

AT = datetime(2026, 11, 17, 0, 0, 0, tzinfo=timezone.utc)
IP = "1.2.3.4"


def ev(source="threatfox", confidence=75, observed="2026-11-16T00:00:00Z", indicator=IP,
       indicator_type="ip", eid=None):
    return {
        "evidence_id": eid or f"{source}:{indicator}:{observed[:10]}",
        "source": source,
        "indicator": indicator,
        "indicator_type": indicator_type,
        "verdict": "malicious" if source == "threatfox" else "suspicious",
        "confidence": confidence,
        "observed_at": observed,
        "threat_type": "botnet_cc" if source == "threatfox" else None,
        "malware": "Vidar" if source == "threatfox" else None,
        "raw_ref": {"file": f"data/raw/{source}/{source}-{observed[:10]}.txt", "row": 1},
    }


# --- building blocks ------------------------------------------------------------

def test_freshness_full_then_linear_then_zero():
    assert freshness(0, 30) == 1.0
    assert freshness(30, 30) == 1.0
    assert freshness(45, 30) == pytest.approx(0.5)
    assert freshness(60, 30) == 0.0
    assert freshness(400, 30) == 0.0


def test_combine_noisy_or():
    assert combine([]) == 0.0
    assert combine([60]) == 60.0
    assert combine([60, 50]) == 80.0  # 1 - 0.4 x 0.5
    assert combine([100, 100]) == 100.0


def test_more_agreeing_evidence_never_lowers_score():
    assert combine([60, 10]) >= combine([60])


@pytest.mark.parametrize("score,action", [(0, "ignore"), (39.9, "ignore"), (40, "monitor"),
                                          (69.9, "monitor"), (70, "block"), (100, "block")])
def test_threshold_edges(score, action):
    assert action_for(score, {"monitor": 40, "block": 70}) == action


# --- FR-7 / FR-8 scoring and actions --------------------------------------------

def test_single_strong_source_blocks():
    d = decide("ip", IP, [ev(confidence=100)], AT)
    assert d["action"] == "block"
    assert d["score"] == 100.0
    assert "single_source" in d["flags"]


def test_two_sources_agreeing_block():
    d = decide("ip", IP, [ev(confidence=75), ev("ipsum", confidence=60)], AT)
    # 75 and 60 x 0.8 = 48 -> 1 - 0.25 x 0.52 = 87
    assert d["score"] == 87.0
    assert d["action"] == "block"
    assert d["flags"] == []


def test_low_score_ignored():
    d = decide("ip", IP, [ev("ipsum", confidence=20)], AT)
    assert d["score"] == 16.0
    assert d["action"] == "ignore"


# --- SR-1 single source cap -----------------------------------------------------

def test_sr1_single_source_below_90_capped_at_monitor():
    d = decide("domain", "bad.test", [ev(confidence=75, indicator="bad.test", indicator_type="domain")], AT)
    assert d["score"] == 75.0
    assert d["action"] == "monitor"
    assert "SR-1" in d["explanation"]["rules_applied"]
    assert "SR-1 caps" in d["explanation"]["summary"]


def test_sr1_single_source_at_90_can_block():
    d = decide("ip", IP, [ev(confidence=90)], AT)
    assert d["action"] == "block"
    assert "SR-1" not in d["explanation"]["rules_applied"]


# --- SR-2 allowlist -------------------------------------------------------------

def test_sr2_allowlisted_never_blocked():
    policy = load_policy({"allowlist": [f"ip:{IP}"]})
    d = decide("ip", IP, [ev(confidence=100), ev("ipsum", confidence=90)], AT, policy)
    assert d["action"] == "monitor"
    assert "allowlisted" in d["flags"]
    assert "SR-2" in d["explanation"]["rules_applied"]


# --- SR-3 staleness -------------------------------------------------------------

def test_sr3_old_evidence_weight_reduced():
    # ThreatFox max age 30 days; 45 days old -> weight 0.5
    d = decide("ip", IP, [ev(confidence=100, observed="2026-10-03T00:00:00Z")], AT)
    assert d["evidence"][0]["weight"] == 0.5
    assert d["score"] == 50.0
    assert d["action"] == "monitor"
    assert "stale" in d["flags"]
    assert "SR-3" in d["explanation"]["rules_applied"]


def test_sr3_very_old_evidence_ignored():
    d = decide("ip", IP, [ev(confidence=100, observed="2026-09-01T00:00:00Z")], AT)
    assert d["evidence"][0]["weight"] == 0
    assert d["score"] == 0.0
    assert d["action"] == "ignore"
    assert {"stale", "insufficient_evidence"} <= set(d["flags"])
    # SR-10: the ignored evidence is still listed, so the decision is traceable
    assert len(d["evidence"]) == 1


def test_sr3_ipsum_has_shorter_max_age():
    d = decide("ip", IP, [ev("ipsum", confidence=90, observed="2026-11-01T00:00:00Z")], AT)  # 16 days
    assert d["evidence"][0]["weight"] == 0


# --- SR-4 expiry ----------------------------------------------------------------

def test_sr4_every_decision_expires_after_decided_at():
    d = decide("ip", IP, [ev()], AT)
    assert d["expires_at"] == "2026-11-24T00:00:00Z"
    assert d["expires_at"] > d["decided_at"]
    assert "SR-4" in d["explanation"]["rules_applied"]


# --- SR-5 conflicting -----------------------------------------------------------

def test_sr5_conflicting_sources_capped_at_monitor():
    # ThreatFox 100 now, IPsum dropped the IP 20 days ago (ignored -> current 0)
    evidence = [ev(confidence=100), ev("ipsum", confidence=90, observed="2026-10-28T00:00:00Z")]
    d = decide("ip", IP, evidence, AT)
    assert "conflicting" in d["flags"]
    assert d["action"] == "monitor"
    assert "SR-5" in d["explanation"]["rules_applied"]
    assert "disagree" in d["explanation"]["summary"]


def test_sr5_small_difference_is_not_conflict():
    d = decide("ip", IP, [ev(confidence=75), ev("ipsum", confidence=40)], AT)
    assert "conflicting" not in d["flags"]


# --- SR-9 / SR-10 / SR-12 -------------------------------------------------------

def test_sr9_newest_evidence_age_shown():
    d = decide("ip", IP, [ev(observed="2026-11-10T00:00:00Z"), ev("ipsum", observed="2026-11-15T00:00:00Z")], AT)
    assert d["explanation"]["newest_evidence_age_days"] == 2.0


def test_no_evidence_gives_ignore_with_flag():
    d = decide("ip", IP, [], AT)
    assert d["action"] == "ignore"
    assert d["flags"] == ["insufficient_evidence"]
    assert "Not found" in d["explanation"]["summary"]


def test_sr12_refuses_evidence_for_another_indicator():
    with pytest.raises(ValueError):
        decide("ip", IP, [ev(indicator="5.6.7.8")], AT)
    with pytest.raises(ValueError):
        decide("domain", IP, [ev()], AT)


# --- FR-11 explanation, NFR-4 reproducibility, schema shape ---------------------

def test_explanation_names_sources_score_and_threshold():
    s = decide("ip", IP, [ev(confidence=75), ev("ipsum", confidence=60)], AT)["explanation"]["summary"]
    assert s.startswith("Block:")
    assert "ThreatFox" in s and "IPsum" in s and "Vidar" in s
    assert "Score 87" in s and "70" in s


def test_same_input_same_decision():
    evidence = [ev(confidence=75), ev("ipsum", confidence=60)]
    assert decide("ip", IP, evidence, AT) == decide("ip", IP, list(reversed(evidence)), AT)


def test_decision_has_schema_fields():
    d = decide("ip", IP, [ev()], AT)
    for key in ("decision_id", "indicator", "indicator_type", "action", "score", "flags", "explanation",
                "evidence", "policy", "decided_at", "expires_at", "engine_version"):
        assert key in d
    assert set(d["evidence"][0]) == {"evidence_id", "source", "verdict", "confidence", "observed_at",
                                     "age_days", "weight", "contribution", "raw_ref"}
    assert len(d["policy"]["sha256"]) == 64
    json.dumps(d)  # serialisable


def test_policy_change_changes_outcome_without_code_change():
    # NFR-5: lowering the monitor threshold in the policy is enough
    evidence = [ev("ipsum", confidence=20)]  # score 16
    assert decide("ip", IP, evidence, AT)["action"] == "ignore"
    policy = load_policy({"thresholds": {"monitor": 10, "block": 70}})
    d = decide("ip", IP, evidence, AT, policy)
    assert d["action"] == "monitor"
    assert d["policy"]["sha256"] != decide("ip", IP, evidence, AT)["policy"]["sha256"]


# --- FR-12 command line ---------------------------------------------------------

@pytest.mark.parametrize("value,itype", [("1.2.3.4", "ip"), ("1.2.3.4:443", "ip"), ("Bad.Test", "domain"),
                                         ("http://x.test/a", "url"), ("a" * 32, "md5"), ("A" * 64, "sha256")])
def test_guess_type(value, itype):
    assert guess_type(value) == itype


def test_cli_single_indicator(tmp_path, capsys):
    path = tmp_path / "evidence.jsonl"
    records = [ev(confidence=75), ev("ipsum", confidence=60), ev(indicator="11.2.3.4")]
    path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in records))
    assert len(find_evidence(path, "ip", normalise_input("1.2.3.4:80", "ip"))) == 2
    assert main(["1.2.3.4", "--at", "2026-11-17T00:00:00Z", "--evidence", str(path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["action"] == "block"


def test_cli_all(tmp_path, capsys):
    path = tmp_path / "evidence.jsonl"
    records = [ev(confidence=75), ev("ipsum", confidence=60), ev(indicator="11.2.3.4", confidence=10)]
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    out_file = tmp_path / "decisions.jsonl"
    assert main(["--all", "--at", "2026-11-17T00:00:00Z", "--evidence", str(path), "--out", str(out_file)]) == 0
    lines = out_file.read_text().splitlines()
    assert len(lines) == 2
    assert "block: 1" in capsys.readouterr().out
