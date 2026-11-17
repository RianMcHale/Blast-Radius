"""Tests for M3: loaders, raw_ref, normalising, duplicates and gaps.

Run from the repo root:  python -m pytest
Each test writes small fake raw files into a temporary folder.
"""

import json
import zipfile
from datetime import date

import pytest

from blast_radius.dataset import build, load_evidence, write_outputs
from blast_radius.loaders import (
    RawFileError,
    load_ipsum,
    load_threatfox_daily,
    load_threatfox_export,
)
from blast_radius.normalise import ipsum_confidence, normalise


# --- helpers ------------------------------------------------------------------

def tf_item(ioc_id, ioc, ioc_type="domain", confidence=75, first="2026-11-01 10:00:00 UTC", last=None):
    return {
        "id": str(ioc_id), "ioc": ioc, "ioc_type": ioc_type, "threat_type": "botnet_cc",
        "malware_printable": "Vidar", "confidence_level": confidence,
        "first_seen": first, "last_seen": last,
    }


def write_tf_daily(raw, day, items, status="ok"):
    path = raw / "threatfox" / f"threatfox-daily-{day}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"query_status": status, "data": items}), encoding="utf-8")
    return path


def write_ipsum(raw, day, rows):
    path = raw / "ipsum" / f"ipsum-{day}.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "# IPsum Threat Intelligence Feed\n# comment\n" + "".join(f"{ip}\t{n}\n" for ip, n in rows)
    path.write_text(body, encoding="utf-8")
    return path


EXPORT_CSV = (
    "################################################################\n"
    "# ThreatFox IOCs: full data dump (CSV)                          #\n"
    "# Last updated: 2026-10-21 09:41:02 UTC                         #\n"
    "#\n"
    '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"\n'
    '"2026-10-20 08:00:00", "111", "1.2.3.4:443", "ip:port", "botnet_cc", "win.vidar", "", "Vidar", "", "100", "", "", "0", "someone"\n'
    '"2026-10-20 09:00:00", "112", "Bad.Example.TEST", "domain", "payload_delivery", "win.x", "", "X", "2026-10-21 01:00:00", "50", "", "", "0", "someone"\n'
    "# end\n"
)


# --- 3.1 loaders ----------------------------------------------------------------

def test_threatfox_daily_loader_reads_every_item(tmp_path):
    path = write_tf_daily(tmp_path, "2026-11-01", [tf_item(1, "a.test"), tf_item(2, "b.test")])
    rows = list(load_threatfox_daily(path))
    assert len(rows) == 2
    assert rows[0].fields["ioc"] == "a.test"


def test_threatfox_export_loader_reads_zip(tmp_path):
    path = tmp_path / "threatfox" / "threatfox-full-2026-10-21.zip"
    path.parent.mkdir()
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("full.csv", EXPORT_CSV)
    rows = list(load_threatfox_export(path))
    assert [r.fields["ioc_id"] for r in rows] == ["111", "112"]
    assert rows[0].collected_at == "2026-10-21T09:41:02Z"


def test_ipsum_loader_skips_comments(tmp_path):
    path = write_ipsum(tmp_path, "2026-11-01", [("9.9.9.9", 3), ("8.8.4.4", 1)])
    rows = list(load_ipsum(path))
    assert [r.fields for r in rows] == [{"ip": "9.9.9.9", "count": 3}, {"ip": "8.8.4.4", "count": 1}]


# --- 3.2 raw_ref ----------------------------------------------------------------

def test_raw_ref_points_to_the_exact_line(tmp_path):
    path = write_ipsum(tmp_path, "2026-11-01", [("9.9.9.9", 3), ("8.8.4.4", 1)])
    row = list(load_ipsum(path, root=tmp_path))[1]
    assert row.raw_ref == {"file": "ipsum/ipsum-2026-11-01.txt", "row": 4}
    line = path.read_text().splitlines()[row.raw_ref["row"] - 1]
    assert line.startswith("8.8.4.4")


def test_raw_ref_for_export_row(tmp_path):
    path = tmp_path / "threatfox" / "export.csv"
    path.parent.mkdir()
    path.write_text(EXPORT_CSV)
    row = list(load_threatfox_export(path))[1]
    line = path.read_text().splitlines()[row.raw_ref["row"] - 1]
    assert '"112"' in line


def test_raw_files_are_not_changed(tmp_path):
    path = write_tf_daily(tmp_path, "2026-11-01", [tf_item(1, "a.test")])
    before = path.read_bytes()
    build(tmp_path)
    assert path.read_bytes() == before


# --- 3.3 normalising ------------------------------------------------------------

def test_threatfox_ip_port_is_split(tmp_path):
    path = write_tf_daily(tmp_path, "2026-11-01", [tf_item(5, "1.2.3.4:8080", "ip:port")])
    ev = normalise(next(load_threatfox_daily(path)))
    assert (ev.indicator, ev.indicator_type, ev.port) == ("1.2.3.4", "ip", 8080)
    assert ev.evidence_id == "threatfox:5"
    assert ev.verdict == "malicious"
    assert ev.first_seen == "2026-11-01T10:00:00Z"
    assert ev.observed_at == ev.first_seen  # no last_seen given


def test_threatfox_domain_and_url_are_lower_cased(tmp_path):
    items = [tf_item(1, "Bad.Example.TEST."), tf_item(2, "HTTP://Evil.TEST/Path?x=1", "url")]
    path = write_tf_daily(tmp_path, "2026-11-01", items)
    evs = [normalise(r) for r in load_threatfox_daily(path)]
    assert evs[0].indicator == "bad.example.test"
    assert evs[1].indicator == "http://evil.test/Path?x=1"  # path keeps its case


def test_unknown_threatfox_type_is_skipped_and_counted(tmp_path):
    write_tf_daily(tmp_path, "2026-11-01", [tf_item(1, "a.test"), tf_item(2, "xyz", "sha3_384_hash")])
    result = build(tmp_path)
    assert result.counts["rows_skipped:threatfox"] == 1
    assert len(result.evidence) == 1


@pytest.mark.parametrize("count,expected", [(1, 20), (2, 40), (3, 60), (4, 75), (5, 90), (9, 90)])
def test_ipsum_count_to_confidence(count, expected):
    assert ipsum_confidence(count) == expected


def test_ipsum_record(tmp_path):
    path = write_ipsum(tmp_path, "2026-11-01", [("9.9.9.9", 3)])
    ev = normalise(next(load_ipsum(path)))
    assert ev.evidence_id == "ipsum:2026-11-01:9.9.9.9"
    assert (ev.verdict, ev.confidence, ev.observed_at) == ("suspicious", 60, "2026-11-01T00:00:00Z")


# --- 3.4 duplicates -------------------------------------------------------------

def test_same_ip_on_two_days_is_merged(tmp_path):
    write_ipsum(tmp_path, "2026-11-01", [("9.9.9.9", 2)])
    write_ipsum(tmp_path, "2026-11-02", [("9.9.9.9", 5)])
    result = build(tmp_path)
    [ev] = result.evidence.values()
    assert ev.sightings == 2
    assert ev.first_seen == "2026-11-01T00:00:00Z"
    assert ev.last_seen == ev.observed_at == "2026-11-02T00:00:00Z"
    assert ev.confidence == 90  # from the latest day
    assert [r["file"].split("/")[-1] for r in ev.raw_refs] == ["ipsum-2026-11-01.txt", "ipsum-2026-11-02.txt"]


def test_same_threatfox_ioc_in_two_files_is_one_record(tmp_path):
    write_tf_daily(tmp_path, "2026-11-01", [tf_item(7, "a.test", confidence=50)])
    write_tf_daily(tmp_path, "2026-11-02", [tf_item(7, "a.test", confidence=100, last="2026-11-02 08:00:00 UTC")])
    [ev] = build(tmp_path).evidence.values()
    assert ev.source_ids == ["threatfox:7"]
    assert ev.confidence == 100
    assert ev.observed_at == "2026-11-02T08:00:00Z"


def test_same_ip_different_ports_is_one_record(tmp_path):
    items = [tf_item(1, "1.2.3.4:80", "ip:port"), tf_item(2, "1.2.3.4:443", "ip:port")]
    write_tf_daily(tmp_path, "2026-11-01", items)
    [ev] = build(tmp_path).evidence.values()
    assert ev.ports == [80, 443]
    assert ev.source_ids == ["threatfox:1", "threatfox:2"]


def test_sources_are_never_merged_together(tmp_path):
    write_tf_daily(tmp_path, "2026-11-01", [tf_item(1, "9.9.9.9:80", "ip:port")])
    write_ipsum(tmp_path, "2026-11-01", [("9.9.9.9", 1)])
    assert len(build(tmp_path).evidence) == 2


# --- 3.4 failed fetches and gaps ------------------------------------------------

def test_missing_day_is_a_gap(tmp_path):
    write_ipsum(tmp_path, "2026-11-01", [("9.9.9.9", 1)])
    write_ipsum(tmp_path, "2026-11-03", [("9.9.9.9", 1)])
    gaps = build(tmp_path).gaps
    assert gaps == [{"source": "ipsum", "date": "2026-11-02", "reason": "missing: no snapshot saved"}]


def test_failed_fetch_file_is_a_gap_and_not_used(tmp_path):
    write_tf_daily(tmp_path, "2026-11-01", [tf_item(1, "a.test")])
    write_tf_daily(tmp_path, "2026-11-02", [], status="no_result")
    result = build(tmp_path)
    assert [(g["date"], g["reason"].split(":")[0]) for g in result.gaps] == [("2026-11-02", "unreadable")]
    assert result.counts["files_unreadable"] == 1


def test_corrupt_json_is_a_gap(tmp_path):
    path = tmp_path / "threatfox" / "threatfox-daily-2026-11-01.json"
    path.parent.mkdir()
    path.write_text("{not json")
    with pytest.raises(RawFileError):
        list(load_threatfox_daily(path))
    assert build(tmp_path).gaps[0]["date"] == "2026-11-01"


def test_gaps_up_to_until_date(tmp_path):
    write_ipsum(tmp_path, "2026-11-01", [("9.9.9.9", 1)])
    gaps = build(tmp_path, until=date(2026, 11, 3)).gaps
    assert [g["date"] for g in gaps] == ["2026-11-02", "2026-11-03"]


# --- whole build ----------------------------------------------------------------

def test_build_is_reproducible_and_round_trips(tmp_path):
    raw = tmp_path / "raw"
    write_tf_daily(raw, "2026-11-01", [tf_item(1, "a.test"), tf_item(2, "1.2.3.4:80", "ip:port")])
    write_ipsum(raw, "2026-11-01", [("9.9.9.9", 2)])
    write_outputs(build(raw), tmp_path / "out1")
    write_outputs(build(raw), tmp_path / "out2")
    for name in ("evidence.jsonl", "gaps.json", "report.json"):
        assert (tmp_path / "out1" / name).read_bytes() == (tmp_path / "out2" / name).read_bytes()
    evs = load_evidence(tmp_path / "out1" / "evidence.jsonl")
    assert {e.indicator for e in evs} == {"a.test", "1.2.3.4", "9.9.9.9"}
