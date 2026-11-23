"""Tests for M5 issue 5.2: every decision records policy version, evidence
references and expiry, and a decision that breaks a rule is rejected
(FR-15, SR-1, SR-2, SR-4, SR-5, SR-6, SR-10)."""

import copy
from datetime import datetime, timezone

import pytest

from blast_radius.checks import DecisionError, check_decision, require_valid
from blast_radius.engine import decide
from blast_radius.policy import load_policy

AT = datetime(2026, 11, 23, 0, 0, 0, tzinfo=timezone.utc)
IP = "1.2.3.4"
POLICY = load_policy()


def ev(source="threatfox", confidence=95, observed="2026-11-22T00:00:00Z"):
    return {"evidence_id": f"{source}:{observed[:10]}:{IP}", "source": source, "indicator": IP,
            "indicator_type": "ip", "verdict": "malicious", "confidence": confidence,
            "observed_at": observed, "threat_type": None, "malware": None,
            "raw_ref": {"file": f"data/raw/{source}/{source}-{observed[:10]}.txt", "row": 7}}


def good_decision():
    return decide("ip", IP, [ev(), ev("ipsum", confidence=60)], AT, POLICY)


def broken(**changes):
    d = copy.deepcopy(good_decision())
    for key, value in changes.items():
        if value is ...:
            del d[key]
        else:
            d[key] = value
    return d


def errors(d, **kwargs):
    return " | ".join(check_decision(d, POLICY, **kwargs))


# --- what a good decision records -------------------------------------------------

def test_engine_decision_passes_every_check():
    assert check_decision(good_decision(), POLICY) == []


def test_decision_records_policy_version_and_hash():
    d = good_decision()
    assert d["policy"] == {"id": "default", "version": "0.1.0", "sha256": POLICY["sha256"]}


def test_decision_records_evidence_id_and_raw_ref():
    d = good_decision()
    assert {i["evidence_id"] for i in d["evidence"]} == {"threatfox:2026-11-22:1.2.3.4", "ipsum:2026-11-22:1.2.3.4"}
    assert all(i["raw_ref"]["row"] == 7 for i in d["evidence"])


def test_decision_records_expiry_from_policy():
    d = decide("ip", IP, [ev()], AT, load_policy({"expiry_days": 3}))
    assert d["expires_at"] == "2026-11-26T00:00:00Z"


def test_not_found_decision_is_allowed_with_no_evidence():
    assert check_decision(decide("ip", IP, [], AT, POLICY), POLICY) == []


# --- rejected decisions ----------------------------------------------------------

@pytest.mark.parametrize("field", ["policy", "evidence", "expires_at", "decided_at", "engine_version"])
def test_missing_field_rejected(field):
    assert f"{field}: missing" in errors(broken(**{field: ...}))


def test_sr10_monitor_without_evidence_rejected():
    assert "evidence: empty" in errors(broken(evidence=[], action="monitor"))


def test_sr10_evidence_without_raw_ref_rejected():
    d = good_decision()
    d["evidence"][0]["raw_ref"] = None
    assert "evidence[1].raw_ref: missing" in errors(d)


def test_sr10_evidence_id_not_in_dataset_rejected():
    msg = errors(good_decision(), evidence_ids={"threatfox:2026-11-22:1.2.3.4"})
    assert "evidence[2].evidence_id" in msg and "not in the evidence dataset" in msg


def test_sr4_expiry_not_after_decision_rejected():
    d = good_decision()
    assert "expires_at: must be later" in errors(broken(expires_at=d["decided_at"]))


def test_sr6_decision_from_another_policy_rejected():
    other = decide("ip", IP, [ev()], AT, load_policy({"expiry_days": 3}))
    assert "policy:" in errors(other)


def test_sr1_single_weak_source_block_rejected():
    d = decide("ip", IP, [ev(confidence=80)], AT, POLICY)
    assert d["action"] == "monitor"  # engine caps it
    d["action"] = "block"            # a bug elsewhere must still be caught
    assert "breaks SR-1" in errors(d)


def test_sr2_allowlisted_block_rejected():
    d = broken(action="block", flags=["allowlisted"])
    assert "breaks SR-2" in errors(d)


def test_sr5_conflicting_block_rejected():
    assert "breaks SR-5" in errors(broken(action="block", flags=["conflicting"]))


def test_unknown_action_and_flag_rejected():
    msg = errors(broken(action="quarantine", flags=["maybe"]))
    assert "action: must be one of" in msg and "flags: unknown" in msg


def test_require_valid_raises_with_reasons():
    with pytest.raises(DecisionError, match="expires_at"):
        require_valid(broken(expires_at="2026-01-01T00:00:00Z"), POLICY)
