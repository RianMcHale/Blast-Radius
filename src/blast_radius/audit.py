"""Decision log: saved decisions that can be listed after a restart (M5: FR-16).

Decisions are appended, one JSON object per line, to data/log/decisions.jsonl.
The file is only ever appended to. Each saved decision gets a `sequence`
number, starting at 1. A decision is checked (checks.py) before it is saved,
and a decision that fails a check is never written.

  python -m blast_radius.audit list                   every saved decision
  python -m blast_radius.audit list --last 20
  python -m blast_radius.audit list --indicator 1.2.3.4
  python -m blast_radius.audit show 42                one decision in full

Decisions are saved by the decide command with --save.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import deque
from pathlib import Path
from typing import Iterable, Iterator

from .checks import require_valid
from .policy import REPO_ROOT

DEFAULT_LOG = REPO_ROOT / "data" / "log" / "decisions.jsonl"


class LogError(Exception):
    """The log file cannot be read or appended to safely."""


def canonical_json(record: dict) -> str:
    """Keys sorted, no extra spaces, UTF-8 (decision-schema.md section 5)."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _last_line(path: Path) -> str | None:
    """The last non-empty line of the file, read from the end (the log can be large)."""
    if not path.exists() or path.stat().st_size == 0:
        return None
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        end = fh.tell()
        chunk, data = 4096, b""
        pos = end
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            stripped = data.rstrip(b"\r\n")
            if b"\n" in stripped:
                return stripped.rsplit(b"\n", 1)[1].decode("utf-8")
        stripped = data.rstrip(b"\r\n")
        return stripped.decode("utf-8") if stripped else None


def last_record(path: Path = DEFAULT_LOG) -> dict | None:
    line = _last_line(Path(path))
    if line is None:
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        raise LogError(f"the last line of {path} is not valid JSON (an interrupted write?). "
                       f"Nothing more can be added until it is fixed.") from None


def read_log(path: Path = DEFAULT_LOG) -> Iterator[tuple[int, dict]]:
    """Yield (line number, decision) for every saved decision."""
    path = Path(path)
    if not path.exists():
        return
    with path.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                yield n, json.loads(line)
            except json.JSONDecodeError as exc:
                raise LogError(f"{path} line {n}: not valid JSON ({exc.msg})") from None


def append_decisions(decisions: Iterable[dict], policy: dict, path: Path = DEFAULT_LOG,
                     evidence_ids: set[str] | None = None) -> int:
    """Check each decision, give it the next sequence number and append it.

    Returns how many were saved. Stops at the first decision that fails a
    check (DecisionError); the ones before it stay saved.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    last = last_record(path)
    sequence = last["sequence"] if last else 0
    saved = 0
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        for decision in decisions:
            require_valid(decision, policy, evidence_ids)
            sequence += 1
            record = dict(decision, sequence=sequence)
            fh.write(canonical_json(record) + "\n")
            saved += 1
        fh.flush()
        os.fsync(fh.fileno())
    return saved


# --- command line -------------------------------------------------------------

def _row(d: dict) -> str:
    ind = f"{d.get('indicator_type')}:{d.get('indicator')}"
    if len(ind) > 50:
        ind = ind[:47] + "..."
    pol = d.get("policy", {})
    return (f"{d.get('sequence', '?'):>7}  {d.get('decided_at', '?'):20}  {d.get('action', '?'):7}  "
            f"{d.get('score', 0):5g}  {pol.get('id', '?')} {pol.get('version', '?'):8}  {ind}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m blast_radius.audit",
                                     description="List and check saved decisions.")
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="log file (default data/log/decisions.jsonl)")
    sub = parser.add_subparsers(dest="command", required=True)
    p_list = sub.add_parser("list", help="list saved decisions")
    p_list.add_argument("--last", type=int, default=None, help="only the last N")
    p_list.add_argument("--indicator", default=None, help="only this (normalised) indicator")
    p_show = sub.add_parser("show", help="print one decision in full")
    p_show.add_argument("sequence", type=int)
    args = parser.parse_args(argv)

    if not args.log.exists():
        print(f"no decisions saved yet ({args.log} does not exist)")
        return 0
    try:
        if args.command == "list":
            rows = (d for _, d in read_log(args.log)
                    if args.indicator is None or d.get("indicator") == args.indicator)
            if args.last:
                rows = deque(rows, maxlen=args.last)
            count = 0
            print(f"{'seq':>7}  {'decided_at':20}  {'action':7}  {'score':>5}  policy          indicator")
            for d in rows:
                print(_row(d))
                count += 1
            print(f"{count} decision(s)")
            return 0
        if args.command == "show":
            for _, d in read_log(args.log):
                if d.get("sequence") == args.sequence:
                    print(json.dumps(d, indent=2, ensure_ascii=False))
                    return 0
            print(f"no decision with sequence {args.sequence}", file=sys.stderr)
            return 1
    except LogError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
