"""Loaders for the raw snapshots saved by collect.py (issues 3.1 and 3.2).

Each loader reads one raw file without changing it and yields RawRow objects.
A RawRow holds the source's own fields plus raw_ref, which points back to the
exact file and row the data came from.

Supported files under data/raw/:
  threatfox/threatfox-daily-YYYY-MM-DD.json   API response from collect.py
  threatfox/*.zip or *.csv                     ThreatFox full CSV export
  ipsum/ipsum-YYYY-MM-DD.txt                   IPsum list ("IP<TAB>count")
"""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

DATE_IN_NAME = re.compile(r"(\d{4}-\d{2}-\d{2})")
EXPORT_UPDATED = re.compile(r"Last updated:\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")


class RawFileError(Exception):
    """A raw file is empty or cannot be parsed. Treated as a collection gap."""


@dataclass(frozen=True)
class RawRow:
    source: str            # "threatfox" or "ipsum"
    fields: dict           # the source's own fields, unchanged
    raw_ref: dict          # {"file": ..., "row": n} and "member" for zip files
    collected_at: str      # ISO 8601 UTC, when the raw file was saved
    snapshot_date: str     # YYYY-MM-DD


def _rel(path: Path, root: Path | None) -> str:
    if root is not None:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            pass
    return path.as_posix()


def snapshot_date_from_name(path: Path) -> str | None:
    match = DATE_IN_NAME.search(path.name)
    return match.group(1) if match else None


def _collected_at(path: Path, date: str | None) -> str:
    # collect.py only stores the date in the file name, so midnight UTC of that
    # date is used. Fall back to the file's modified time if there is no date.
    if date:
        return f"{date}T00:00:00Z"
    mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    return mtime.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- ThreatFox daily API file -------------------------------------------------

def load_threatfox_daily(path: Path, root: Path | None = None) -> Iterator[RawRow]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RawFileError(f"{path.name}: cannot read JSON ({exc})") from exc

    data = payload.get("data") if isinstance(payload, dict) else None
    if payload.get("query_status") != "ok" or not isinstance(data, list) or not data:
        raise RawFileError(f"{path.name}: no IOCs (query_status={payload.get('query_status')})")

    date = snapshot_date_from_name(path)
    collected = _collected_at(path, date)
    rel = _rel(path, root)
    for index, item in enumerate(data, start=1):  # 1-based, like the other sources
        yield RawRow(
            source="threatfox",
            fields=item,
            raw_ref={"file": rel, "row": index},
            collected_at=collected,
            snapshot_date=date or collected[:10],
        )


# --- ThreatFox full CSV export ------------------------------------------------

def _open_export_text(path: Path) -> tuple[str, str | None]:
    """Return (csv text, zip member name or None)."""
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            members = [n for n in archive.namelist() if n.lower().endswith(".csv")]
            if not members:
                raise RawFileError(f"{path.name}: zip has no CSV inside")
            member = members[0]
            return archive.read(member).decode("utf-8", errors="replace"), member
    return path.read_text(encoding="utf-8", errors="replace"), None


def load_threatfox_export(path: Path, root: Path | None = None) -> Iterator[RawRow]:
    """Read the full export. Its header line is a comment that starts with
    '# "first_seen_utc"', and values are quoted and separated by ', '."""
    try:
        text, member = _open_export_text(path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise RawFileError(f"{path.name}: cannot open export ({exc})") from exc

    lines = text.splitlines()
    header: list[str] | None = None
    updated: str | None = None
    first_data_line = 0
    for number, line in enumerate(lines, start=1):
        if line.startswith("#"):
            found = EXPORT_UPDATED.search(line)
            if found:
                updated = found.group(1).replace(" ", "T") + "Z"
            if "first_seen_utc" in line:
                header_text = line.lstrip("#").strip()
                header = next(csv.reader([header_text], skipinitialspace=True))
            continue
        first_data_line = number
        break

    if header is None or first_data_line == 0:
        raise RawFileError(f"{path.name}: no header or no rows in export")

    date = snapshot_date_from_name(path) or (updated[:10] if updated else None)
    collected = updated or _collected_at(path, date)
    ref_base = {"file": _rel(path, root)}
    if member:
        ref_base["member"] = member

    body = "\n".join(lines[first_data_line - 1:])
    reader = csv.reader(io.StringIO(body), skipinitialspace=True)
    count = 0
    for offset, values in enumerate(reader):
        if not values or values[0].startswith("#"):
            continue
        count += 1
        yield RawRow(
            source="threatfox",
            fields=dict(zip(header, values)),
            raw_ref={**ref_base, "row": first_data_line + offset},  # line in file, 1-based
            collected_at=collected,
            snapshot_date=date or collected[:10],
        )
    if count == 0:
        raise RawFileError(f"{path.name}: export has no rows")


# --- IPsum --------------------------------------------------------------------

def load_ipsum(path: Path, root: Path | None = None) -> Iterator[RawRow]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise RawFileError(f"{path.name}: cannot read ({exc})") from exc

    date = snapshot_date_from_name(path)
    collected = _collected_at(path, date)
    rel = _rel(path, root)
    count = 0
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or not parts[1].isdigit():
            continue  # skip malformed lines rather than failing the whole file
        count += 1
        yield RawRow(
            source="ipsum",
            fields={"ip": parts[0], "count": int(parts[1])},
            raw_ref={"file": rel, "row": number},
            collected_at=collected,
            snapshot_date=date or collected[:10],
        )
    if count == 0:
        raise RawFileError(f"{path.name}: no IPs")


# --- Picking the right loader -------------------------------------------------

def loader_for(path: Path):
    """Return the loader for a raw file, or None if the file is not a snapshot."""
    parent = path.parent.name.lower()
    name = path.name.lower()
    if parent == "threatfox":
        if name.endswith(".json"):
            return load_threatfox_daily
        if name.endswith((".zip", ".csv")):
            return load_threatfox_export
    if parent == "ipsum" and name.endswith(".txt"):
        return load_ipsum
    return None


def raw_files(raw_dir: Path) -> list[Path]:
    """All snapshot files under raw_dir, sorted by source then name."""
    return sorted(p for p in raw_dir.rglob("*") if p.is_file() and loader_for(p))
