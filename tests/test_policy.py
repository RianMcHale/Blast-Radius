"""Tests for M5 issue 5.1: policy in YAML with validation (FR-13, FR-14, SR-6).

Each test that rejects a file checks that the error names the bad field.
"""

import hashlib
from pathlib import Path

import pytest
import yaml

from blast_radius.engine import decide
from blast_radius.policy import (DEFAULT_POLICY_PATH, PolicyError, load_policy, main,
                                 validate_policy)

GOOD = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def write_policy(tmp_path: Path, **changes) -> Path:
    data = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    for key, value in changes.items():
        if value is ...:
            del data[key]
        else:
            data[key] = value
    return write(tmp_path, yaml.safe_dump(data, sort_keys=False))


def errors_for(tmp_path, **changes) -> str:
    with pytest.raises(PolicyError) as info:
        load_policy(path=write_policy(tmp_path, **changes))
    return str(info.value)


# --- the shipped policy -----------------------------------------------------------

def test_default_policy_file_is_valid():
    assert validate_policy(GOOD) == []


def test_load_policy_records_hash_of_the_file():
    policy = load_policy()
    assert policy["id"] == "default"
    assert policy["version"] == "0.1.0"
    assert policy["sha256"] == hashlib.sha256(DEFAULT_POLICY_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def test_weights_are_not_in_code():
    # FR-13: the numbers come from the YAML file only.
    source = (Path(__file__).resolve().parents[1] / "src" / "blast_radius" / "policy.py").read_text()
    assert "max_age_days\": 30" not in source and "\"block\": 70" not in source


def test_decision_records_policy_id_version_and_file_hash():
    d = decide("ip", "1.2.3.4", [], None, load_policy())
    assert d["policy"] == {"id": "default", "version": "0.1.0",
                           "sha256": hashlib.sha256(DEFAULT_POLICY_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest()}


def test_changing_the_file_changes_the_hash(tmp_path):
    a = load_policy(path=write_policy(tmp_path))
    b = load_policy(path=write_policy(tmp_path, expiry_days=14))
    assert a["sha256"] != b["sha256"]


# --- SR-6: refuse to run with a bad policy, and name the field -------------------

@pytest.mark.parametrize("field", ["id", "version", "sources", "thresholds", "expiry_days",
                                   "single_source_block_confidence", "conflict_margin", "allowlist"])
def test_missing_field_rejected(tmp_path, field):
    assert f"{field}: missing" in errors_for(tmp_path, **{field: ...})


@pytest.mark.parametrize("changes,expected", [
    ({"thresholds": {"monitor": 40}}, "thresholds.block: missing"),
    ({"thresholds": {"monitor": 40, "block": 170}}, "thresholds.block: must be"),
    ({"thresholds": {"monitor": 80, "block": 70}}, "thresholds.monitor: must be below thresholds.block"),
    ({"thresholds": {"monitor": "forty", "block": 70}}, "thresholds.monitor: must be a number"),
    ({"sources": {"threatfox": {"weight": 1.5, "max_age_days": 30}}}, "sources.threatfox.weight: must be"),
    ({"sources": {"threatfox": {"weight": -0.1, "max_age_days": 30}}}, "sources.threatfox.weight: must be"),
    ({"sources": {"threatfox": {"weight": True, "max_age_days": 30}}}, "sources.threatfox.weight: must be a number"),
    ({"sources": {"threatfox": {"weight": 1.0, "max_age_days": 0}}}, "sources.threatfox.max_age_days: must be"),
    ({"sources": {"threatfox": {"weight": 1.0}}}, "sources.threatfox.max_age_days: missing"),
    ({"sources": {}}, "sources: must list at least one source"),
    ({"expiry_days": 0}, "expiry_days: must be"),
    ({"single_source_block_confidence": 101}, "single_source_block_confidence: must be"),
    ({"conflict_margin": -5}, "conflict_margin: must be"),
    ({"version": 1.0}, "version: must be a string like \"0.1.0\" (put it in quotes)"),
    ({"id": "My Policy"}, "id: must be lower-case"),
    ({"allowlist": "ip:8.8.8.8"}, "allowlist: must be a list"),
])
def test_invalid_value_rejected_and_named(tmp_path, changes, expected):
    assert expected in errors_for(tmp_path, **changes)


def test_unknown_field_rejected(tmp_path):
    # a typo must not be ignored: "treshold" would leave the real value unset
    assert "treshold: unknown field" in errors_for(tmp_path, treshold=50)


def test_unknown_source_field_rejected(tmp_path):
    msg = errors_for(tmp_path, sources={"ipsum": {"weight": 0.8, "max_age_days": 7, "max_age": 3}})
    assert "sources.ipsum.max_age: unknown field" in msg


def test_every_problem_is_reported_at_once(tmp_path):
    msg = errors_for(tmp_path, expiry_days=-1, conflict_margin=500)
    assert "expiry_days" in msg and "conflict_margin" in msg


@pytest.mark.parametrize("entry,expected", [
    ("8.8.8.8", "allowlist[1]: must be \"type:indicator\""),
    ("host:8.8.8.8", "unknown indicator type 'host'"),
    ("ip:999.1.1.1", "is not a valid ip"),
    ("domain:Example.COM", "write it as \"domain:example.com\""),
    ("md5:abc", "is not a valid md5"),
])
def test_bad_allowlist_entry_rejected(tmp_path, entry, expected):
    assert expected in errors_for(tmp_path, allowlist=[entry])


def test_good_allowlist_accepted(tmp_path):
    entries = ["ip:8.8.8.8", "domain:example.com", "url:https://example.com/a",
               "md5:" + "a" * 32]
    assert load_policy(path=write_policy(tmp_path, allowlist=entries))["allowlist"] == entries


def test_duplicate_key_rejected(tmp_path):
    text = DEFAULT_POLICY_PATH.read_text(encoding="utf-8") + "\nexpiry_days: 30\n"
    with pytest.raises(PolicyError, match="duplicate key 'expiry_days'"):
        load_policy(path=write(tmp_path, text))


def test_broken_yaml_rejected_with_line(tmp_path):
    with pytest.raises(PolicyError, match="not valid YAML.*line"):
        load_policy(path=write(tmp_path, "id: default\nthresholds: [monitor: 40\n"))


def test_empty_file_rejected(tmp_path):
    with pytest.raises(PolicyError, match="must be a mapping"):
        load_policy(path=write(tmp_path, ""))


def test_missing_file_rejected(tmp_path):
    with pytest.raises(PolicyError, match="cannot read file"):
        load_policy(path=tmp_path / "nope.yaml")


def test_bad_override_rejected():
    with pytest.raises(PolicyError, match="thresholds.monitor"):
        load_policy({"thresholds": {"monitor": 90, "block": 70}})


def test_override_hash_differs_from_file_hash():
    assert load_policy({"expiry_days": 14})["sha256"] != load_policy()["sha256"]


# --- command line -----------------------------------------------------------------

def test_cli_ok(capsys):
    assert main([str(DEFAULT_POLICY_PATH)]) == 0
    assert "OK" in capsys.readouterr().out


def test_cli_bad_file(tmp_path, capsys):
    assert main([str(write_policy(tmp_path, expiry_days="seven"))]) == 1
    assert "expiry_days: must be a number" in capsys.readouterr().err


def test_windows_line_endings_give_same_hash(tmp_path):
    text = DEFAULT_POLICY_PATH.read_bytes().replace(b"\r\n", b"\n")
    lf = tmp_path / "lf.yaml"
    crlf = tmp_path / "crlf.yaml"
    lf.write_bytes(text)
    crlf.write_bytes(text.replace(b"\n", b"\r\n"))
    assert load_policy(path=lf)["sha256"] == load_policy(path=crlf)["sha256"]


def test_decide_cli_refuses_invalid_policy(tmp_path, capsys):
    from blast_radius.decide import main as decide_main
    evidence = tmp_path / "evidence.jsonl"
    evidence.write_text("", encoding="utf-8")
    bad = write_policy(tmp_path, thresholds={"monitor": 40})
    assert decide_main(["1.2.3.4", "--evidence", str(evidence), "--policy", str(bad)]) == 1
    assert "thresholds.block: missing" in capsys.readouterr().err
