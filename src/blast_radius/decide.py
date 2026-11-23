"""Command line for decisions (FR-12).

One indicator:
  python -m blast_radius.decide 1.2.3.4
  python -m blast_radius.decide bad.example --type domain --at 2026-11-17T00:00:00Z

Every indicator in the dataset (writes data/processed/decisions-preview.jsonl
and prints how many of each action):
  python -m blast_radius.decide --all --at 2026-11-17T00:00:00Z

Add --save to also append the decision(s) to the decision log
(data/log/decisions.jsonl, see audit.py). With --all that is one line per
indicator, about 1 KB each, so the full dataset adds roughly 600 MB per run.

Use --at for reproducible results (NFR-4). Without it the current time is used.
Use --policy to choose a policy file (default policies/default.yaml). The
command stops with the list of bad fields if the policy is invalid (SR-6).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .audit import DEFAULT_LOG, LogError, append_decisions, last_record
from .checks import DecisionError, require_valid
from .engine import decide, parse_time
from .normalise import normalise_domain, normalise_ip, normalise_url, split_ip_port
from .policy import PolicyError, load_policy

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE = REPO_ROOT / "data" / "processed" / "evidence.jsonl"
KEEP = ("evidence_id", "source", "indicator", "indicator_type", "verdict", "confidence",
        "observed_at", "threat_type", "malware", "raw_ref")
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


def guess_type(value: str) -> str:
    value = value.strip()
    if "://" in value:
        return "url"
    try:
        ipaddress.ip_address(split_ip_port(value)[0].strip("[]"))
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) in HASH_TYPES:
        return HASH_TYPES[len(value)]
    return "domain"


def normalise_input(value: str, indicator_type: str) -> str:
    """Same rules as the dataset (SR-12), so the lookup matches."""
    if indicator_type == "ip":
        return normalise_ip(split_ip_port(value)[0])
    if indicator_type == "domain":
        return normalise_domain(value)
    if indicator_type == "url":
        return normalise_url(value)
    return value.strip().lower()


def find_evidence(path: Path, indicator_type: str, indicator: str) -> list[dict]:
    # evidence.jsonl is written with sorted keys and no spaces, so a plain text
    # check skips most lines before parsing them as JSON.
    needle = '"indicator":' + json.dumps(indicator)
    found = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if needle in line:
                rec = json.loads(line)
                if rec["indicator"] == indicator and rec["indicator_type"] == indicator_type:
                    found.append(rec)
    return found


def group_all(path: Path) -> dict[tuple, list[dict]]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rec = json.loads(line)
                groups[(rec["indicator_type"], rec["indicator"])].append({k: rec.get(k) for k in KEEP})
    return groups


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Explained decision for threat indicators.")
    parser.add_argument("indicator", nargs="?", help="IP, domain, URL or hash")
    parser.add_argument("--type", choices=["ip", "domain", "url", "md5", "sha1", "sha256"],
                        help="indicator type (guessed if not given)")
    parser.add_argument("--all", action="store_true", help="decide every indicator in the dataset")
    parser.add_argument("--at", type=parse_time, default=None,
                        help="decision time, e.g. 2026-11-17T00:00:00Z (default: now)")
    parser.add_argument("--policy", type=Path, default=None,
                        help="policy YAML file (default: policies/default.yaml)")
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "data" / "processed" / "decisions-preview.jsonl")
    parser.add_argument("--save", action="store_true", help="append the decision(s) to the decision log")
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="decision log file")
    args = parser.parse_args(argv)

    if not args.evidence.is_file():
        print(f"evidence file not found: {args.evidence} (run python -m blast_radius.dataset first)",
              file=sys.stderr)
        return 1
    try:
        policy = load_policy(path=args.policy)
    except PolicyError as exc:
        print(exc, file=sys.stderr)
        return 1
    at = args.at or datetime.now(timezone.utc).replace(microsecond=0)

    if args.all:
        start = time.perf_counter()
        groups = group_all(args.evidence)
        actions, flags = Counter(), Counter()
        args.out.parent.mkdir(parents=True, exist_ok=True)
        saved = 0
        try:
            with args.out.open("w", encoding="utf-8", newline="\n") as fh:
                def run():
                    for (itype, value) in sorted(groups):
                        d = require_valid(decide(itype, value, groups[(itype, value)], at, policy), policy)
                        actions[d["action"]] += 1
                        flags.update(d["flags"])
                        fh.write(json.dumps(d, sort_keys=True, separators=(",", ":")) + "\n")
                        yield d
                if args.save:
                    saved = append_decisions(run(), policy, args.log)
                else:
                    for _ in run():
                        pass
        except (DecisionError, LogError) as exc:
            print(exc, file=sys.stderr)
            return 1
        print(f"Decisions: {sum(actions.values())} in {time.perf_counter() - start:.0f} s  ->  {args.out}")
        for action in ("block", "monitor", "ignore"):
            print(f"  {action}: {actions[action]}")
        for flag, n in sorted(flags.items()):
            print(f"  flag {flag}: {n}")
        if args.save:
            print(f"Saved {saved} decision(s) to {args.log}")
        return 0

    if not args.indicator:
        parser.error("give an indicator, or --all")
    itype = args.type or guess_type(args.indicator)
    try:
        value = normalise_input(args.indicator, itype)
    except ValueError as exc:
        print(f"not a valid {itype}: {args.indicator} ({exc})", file=sys.stderr)
        return 1
    decision = decide(itype, value, find_evidence(args.evidence, itype, value), at, policy)
    try:
        require_valid(decision, policy)
        if args.save:
            append_decisions([decision], policy, args.log)
    except (DecisionError, LogError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(json.dumps(decision, indent=2))
    if args.save:
        print(f"Saved as decision {last_record(args.log)['sequence']} in {args.log}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
