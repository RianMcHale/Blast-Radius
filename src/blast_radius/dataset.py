"""Build the normalised dataset (issues 3.1 to 3.4).

Reads every raw snapshot, normalises it, merges repeated sightings (FR-6),
records collection gaps (FR-3) and writes:

  data/processed/evidence.jsonl   one merged evidence record per line
  data/processed/gaps.json        missing or unreadable snapshots per source
  data/processed/report.json      counts: rows read, skipped, merged

Run from the repo root:
  python -m blast_radius.dataset                 (with src on PYTHONPATH)
  python -m blast_radius.dataset --until 2026-11-19

The output is sorted and has no timestamps of its own, so building twice from
the same raw files gives identical files (NFR-4).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .loaders import RawFileError, loader_for, raw_files, snapshot_date_from_name
from .normalise import Evidence, normalise

REPO_ROOT = Path(__file__).resolve().parents[2]

# Sources that should have one snapshot per day, and the file name prefix of
# their daily files. The ThreatFox full export is a one-off baseline, so it is
# loaded but not counted for gaps.
DAILY_SOURCES = {"threatfox": "threatfox-daily-", "ipsum": "ipsum-"}


@dataclass
class BuildResult:
    evidence: dict[tuple, Evidence] = field(default_factory=dict)
    gaps: list[dict] = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)
    good_days: dict[str, set] = field(default_factory=dict)
    until: date | None = None


def merge_key(ev: Evidence) -> tuple:
    return (ev.source, ev.indicator_type, ev.indicator)


def merge(existing: Evidence | None, new: Evidence) -> Evidence:
    """Combine two sightings of the same indicator from the same source.

    Keeps the earliest first_seen and the latest last_seen. Confidence, threat
    type, malware and raw_ref come from the most recent sighting, because that
    is what the source currently says. raw_refs keeps the first and latest.
    """
    if existing is None:
        new.raw_refs = [new.raw_ref]
        new.source_ids = [new.evidence_id] if new.source != "ipsum" else []
        new.ports = [new.port] if new.port is not None else []
        return new

    older, newer = (existing, new) if new.observed_at >= existing.observed_at else (new, existing)

    existing.sightings += 1
    existing.first_seen = min(existing.first_seen, new.first_seen)
    existing.last_seen = max(filter(None, [existing.last_seen, new.last_seen, newer.observed_at]))
    existing.observed_at = existing.last_seen
    existing.confidence = newer.confidence
    existing.threat_type = newer.threat_type or older.threat_type
    existing.malware = newer.malware or older.malware
    existing.raw_ref = newer.raw_ref
    existing.collected_at = max(existing.collected_at, new.collected_at)
    if new.port is not None and new.port not in existing.ports:
        existing.ports = sorted(existing.ports + [new.port])
    existing.port = newer.port if newer.port is not None else existing.port
    if new.source != "ipsum" and new.evidence_id not in existing.source_ids:
        existing.source_ids = sorted(existing.source_ids + [new.evidence_id])
    # Keep only the first and latest raw reference. IPsum lists the same IP on
    # most days, so storing every reference would use too much memory.
    first_ref = older.raw_refs[0] if older is existing else new.raw_ref
    existing.raw_refs = [first_ref] if first_ref == existing.raw_ref else [first_ref, existing.raw_ref]
    return existing


def find_gaps(good_days: dict[str, set], bad_files: list[dict], until: date) -> list[dict]:
    """A gap is a day with no readable daily snapshot for a source, between
    that source's first snapshot and `until`."""
    gaps = list(bad_files)
    bad = {(g["source"], g["date"]) for g in bad_files}
    for source in DAILY_SOURCES:
        days = good_days.get(source, set())
        if not days:
            continue
        day = min(date.fromisoformat(d) for d in days)
        while day <= until:
            iso = day.isoformat()
            if iso not in days and (source, iso) not in bad:
                gaps.append({"source": source, "date": iso, "reason": "missing: no snapshot saved"})
            day += timedelta(days=1)
    return sorted(gaps, key=lambda g: (g["source"], g["date"]))


def daily_source(path: Path) -> str | None:
    for source, prefix in DAILY_SOURCES.items():
        if path.parent.name.lower() == source and path.name.lower().startswith(prefix):
            return source
    return None


def build(raw_dir: Path, until: date | None = None, root: Path | None = None) -> BuildResult:
    result = BuildResult(good_days={s: set() for s in DAILY_SOURCES})
    bad_files: list[dict] = []
    files = raw_files(raw_dir)
    # Oldest snapshot first, so later files count as more recent sightings.
    files.sort(key=lambda p: (snapshot_date_from_name(p) or "", p.name))

    for path in files:
        loader = loader_for(path)
        source = daily_source(path)
        snap_date = snapshot_date_from_name(path)
        result.counts["files"] += 1
        pending: list[Evidence] = []
        try:
            for row in loader(path, root):
                result.counts[f"rows_read:{row.source}"] += 1
                ev = normalise(row)
                if ev is None:
                    result.counts[f"rows_skipped:{row.source}"] += 1
                    continue
                pending.append(ev)
        except RawFileError as exc:
            result.counts["files_unreadable"] += 1
            if source and snap_date:
                bad_files.append({"source": source, "date": snap_date, "reason": f"unreadable: {exc}"})
            else:
                print(f"warning: {exc}", file=sys.stderr)
            continue  # nothing from a broken file is used

        if source and snap_date:
            result.good_days[source].add(snap_date)
        for ev in pending:
            key = merge_key(ev)
            if key in result.evidence:
                result.counts[f"merged:{ev.source}"] += 1
            result.evidence[key] = merge(result.evidence.get(key), ev)

    if until is None:
        seen = [d for days in result.good_days.values() for d in days] + [g["date"] for g in bad_files]
        until = max((date.fromisoformat(d) for d in seen), default=datetime.now(timezone.utc).date())
    result.gaps = find_gaps(result.good_days, bad_files, until)
    result.counts["evidence_records"] = len(result.evidence)
    result.until = until
    return result


def coverage(result: BuildResult) -> dict:
    """Share of days with a good snapshot, per source (NFR-6 target: 90%)."""
    out = {}
    for source, days in result.good_days.items():
        gap_days = {g["date"] for g in result.gaps if g["source"] == source}
        total = len(days) + len(gap_days)
        out[source] = {
            "days_ok": len(days),
            "days_gap": len(gap_days),
            "percent_ok": round(100 * len(days) / total, 1) if total else None,
        }
    return out


def write_outputs(result: BuildResult, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    records = sorted(result.evidence.values(), key=lambda e: (e.source, e.indicator_type, e.indicator))
    with (out_dir / "evidence.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for ev in records:
            fh.write(json.dumps(ev.to_dict(), sort_keys=True, separators=(",", ":")) + "\n")
    (out_dir / "gaps.json").write_text(json.dumps(result.gaps, indent=2) + "\n", encoding="utf-8")
    report = {"until": result.until.isoformat(), "counts": dict(sorted(result.counts.items())), "coverage": coverage(result)}
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def load_evidence(path: Path) -> list[Evidence]:
    """Read evidence.jsonl back into Evidence objects (used by the engine in M4)."""
    with path.open(encoding="utf-8") as fh:
        return [Evidence(**json.loads(line)) for line in fh if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the normalised Blast Radius dataset.")
    parser.add_argument("--raw", type=Path, default=REPO_ROOT / "data" / "raw")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "data" / "processed")
    parser.add_argument("--until", type=date.fromisoformat, default=None,
                        help="last day to check for gaps (default: newest snapshot)")
    args = parser.parse_args(argv)

    if not args.raw.is_dir():
        print(f"raw folder not found: {args.raw}", file=sys.stderr)
        return 1
    result = build(args.raw, args.until, root=REPO_ROOT)
    write_outputs(result, args.out)

    print(f"Evidence records: {len(result.evidence)}  ->  {args.out / 'evidence.jsonl'}")
    for key, value in sorted(result.counts.items()):
        if key != "evidence_records":
            print(f"  {key}: {value}")
    for source, cov in coverage(result).items():
        print(f"  coverage {source}: {cov['days_ok']} ok, {cov['days_gap']} gaps ({cov['percent_ok']}%)")
    if result.gaps:
        print(f"Gaps: {len(result.gaps)} (see {args.out / 'gaps.json'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
