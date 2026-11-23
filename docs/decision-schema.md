# Decision schema (v0.4)

Status: v0.4 - 23 Nov 2026. The decision record (sections 3 to 6) now matches what M5 builds: policy loaded from YAML, each evidence item carries its `raw_ref`, decisions saved to a hash-chained log.

Changes in v0.4 (M5):

- Each item in a decision's `evidence` list now includes `raw_ref` (SR-10), so a decision points straight at the raw file and row.
- `policy.sha256` is the SHA-256 of the policy YAML file with CRLF line endings turned into LF, so Windows and GitHub Actions give the same hash.
- A decision with an empty `evidence` list is allowed only for an indicator no source has reported (`action` ignore, flag `insufficient_evidence`).
- The log is `data/log/decisions.jsonl`. Section 5 now lists what `verify` does and does not detect.

v0.3 - 17 Nov 2026: `raw_ref.row` is now 1-based for every source; decision record filled in by the M4 engine.

Previous status: v0.2 - 17 Nov 2026. The evidence record (section 1) and the dataset outputs (section 2) now match what M3 builds (PR #35, issues 3.1 to 3.4). The decision record (sections 3 to 7) is unchanged from v0.1 and will be confirmed in M4-M5.

Changes since v0.1 (21 Oct 2026):

- An evidence record is now one per indicator per source, with repeated sightings merged into it (FR-6). v0.1 said one per observation.
- Added the merge fields `sightings`, `raw_refs`, `source_ids` and `ports`, and the merge rules.
- Wrote down the exact normalisation rules for each indicator type and how missing values are handled.
- `raw_ref` can include `member` for files read from inside a zip.
- `collected_at` is midnight UTC of the snapshot date (the full export uses its "Last updated" time).
- Added section 2: the three files the dataset build writes (`evidence.jsonl`, `gaps.json`, `report.json`).

This document defines the two record types the system produces:

1. an **evidence record**, which is everything one source says about one indicator (output of ingestion, M3)
2. a **decision record**, which is one recommendation with its explanation and audit fields (output of the engine, M4-M5)

All times are UTC in ISO 8601 (`2026-10-21T09:40:48Z`). All records are JSON. Decisions are appended one per line to `data/log/decisions.jsonl` (see section 5).

## 1. Evidence record

One per indicator per source. Built by `blast_radius.dataset` from the raw files and never edited afterwards. Each raw row is normalised first (`normalise.py`). Rows for the same `(source, indicator_type, indicator)` are then merged into one record (`dataset.merge`). The same IP reported by both ThreatFox and IPsum gives two evidence records. The engine combines them in M4.

| Field | Type | Required | Description | ThreatFox source | IPsum source |
| --- | --- | --- | --- | --- | --- |
| `evidence_id` | string | yes | Stable ID of the first sighting: `<source>:<source_record_id or date>` | `threatfox:<id>` (`ioc_id` in the CSV export) | `ipsum:<first snapshot date>:<ip>` |
| `source` | enum | yes | `threatfox` or `ipsum` | constant | constant |
| `indicator` | string | yes | Normalised value (rules below) | `ioc` / `ioc_value` | IP column |
| `indicator_type` | enum | yes | `ip`, `domain`, `url`, `md5`, `sha1`, `sha256` | from `ioc_type` (`ip:port` becomes `ip`, `*_hash` drops the suffix) | `ip` |
| `port` | integer or null | no | Port from the most recent sighting, when the source gives one | split off `ip:port` | null |
| `ports` | list of integer | yes | Every port seen for this indicator, sorted; empty if none | merged | `[]` |
| `verdict` | enum | yes | `malicious` or `suspicious` | `malicious` | `suspicious` |
| `confidence` | integer 0-100 | yes | Source's confidence from the most recent sighting | `confidence_level`, clamped to 0-100; 0 if missing | mapped from list count (see below) |
| `threat_type` | string or null | no | Category, e.g. `botnet_cc`, `payload_delivery` | `threat_type` | null |
| `malware` | string or null | no | Malware family | `malware_printable` | null |
| `first_seen` | datetime | yes | Earliest time the source reported it | `first_seen` / `first_seen_utc` (row skipped if missing) | first snapshot date, 00:00Z |
| `last_seen` | datetime or null | no | Latest report, if known | `last_seen` / `last_seen_utc` (often empty) | latest snapshot date, 00:00Z |
| `observed_at` | datetime | yes | Time used for staleness: `last_seen` if present, else `first_seen` | derived | derived |
| `sightings` | integer >= 1 | yes | Number of raw rows merged into this record | count | count (one per daily list it appears on) |
| `source_ids` | list of string | yes | Every source record ID merged in, sorted | `threatfox:<id>` values | `[]` (IPsum has no record IDs) |
| `raw_ref` | object | yes | The most recent raw row: `{"file": "...", "row": n}`, plus `"member"` for a zip | daily JSON: `row` = position in `data` (1-based); export: line in the CSV (1-based) | line in the file (1-based) |
| `raw_refs` | list of object | yes | The first and the most recent raw row (one item if they are the same) | merged | merged |
| `collected_at` | datetime | yes | When the newest raw file used was saved | snapshot date 00:00Z; full export uses its "Last updated" time | snapshot date 00:00Z |

`raw_ref.file` is relative to the repo root with forward slashes, e.g. `data/raw/ipsum/ipsum-2026-11-16.txt`.

**Normalisation rules**

| Type | Rule | Example |
| --- | --- | --- |
| `ip` | Parsed with Python `ipaddress` (canonical form). Port split off `IPv4:port` and `[IPv6]:port`. | `43.163.242.241:60020` -> `43.163.242.241`, port `60020` |
| `domain` | Trimmed, trailing dot removed, lower case | `Example.COM.` -> `example.com` |
| `url` | Scheme and host lower case, path and query kept as they are, fragment removed | `HTTP://Bad.Example/Path#x` -> `http://bad.example/Path` |
| `md5`, `sha1`, `sha256` | Lower case | |

A row is skipped (counted as `rows_skipped:<source>` in `report.json`, never silently dropped) if it has no ID or value, an `ioc_type` not in the table above, a value that does not parse, or no `first_seen`.

**IPsum count to confidence (initial mapping, to be justified):** 1 list = 20, 2 = 40, 3 = 60, 4 = 75, 5 or more = 90.

**Merge rules (FR-6)**

When a raw row matches an existing record with the same `(source, indicator_type, indicator)`:

- `first_seen` is the earliest; `last_seen` is the latest; `observed_at` becomes `last_seen`.
- `confidence`, `threat_type`, `malware`, `port` and `raw_ref` come from the most recent sighting, because that is what the source currently says. `threat_type` and `malware` fall back to the older value if the newer one is empty.
- `sightings` goes up by one; `ports` and `source_ids` collect every distinct value.
- `raw_refs` keeps only the first and latest reference. IPsum lists the same IP on most days, so keeping every reference would use too much memory.
- `evidence_id` stays as the first sighting's ID.

Files are processed oldest snapshot first, so "most recent" means the latest snapshot date.

**Example (from the 2026-11-16 build)**

```json
{
  "evidence_id": "ipsum:2026-10-21:1.0.164.165",
  "source": "ipsum",
  "indicator": "1.0.164.165",
  "indicator_type": "ip",
  "port": null,
  "ports": [],
  "verdict": "suspicious",
  "confidence": 40,
  "threat_type": null,
  "malware": null,
  "first_seen": "2026-10-21T00:00:00Z",
  "last_seen": "2026-11-16T00:00:00Z",
  "observed_at": "2026-11-16T00:00:00Z",
  "sightings": 27,
  "source_ids": [],
  "raw_ref": {"file": "data/raw/ipsum/ipsum-2026-11-16.txt", "row": 17740},
  "raw_refs": [
    {"file": "data/raw/ipsum/ipsum-2026-10-21.txt", "row": 19866},
    {"file": "data/raw/ipsum/ipsum-2026-11-16.txt", "row": 17740}
  ],
  "collected_at": "2026-11-16T00:00:00Z"
}
```

## 2. Dataset outputs

`python -m blast_radius.dataset` (with `src` on `PYTHONPATH`) reads everything under `data/raw/` and writes three files to `data/processed/` (gitignored). The output is sorted and has no timestamps of its own, so building twice from the same raw files gives identical files (NFR-4).

| File | Contents |
| --- | --- |
| `evidence.jsonl` | One evidence record per line, keys sorted, sorted by `(source, indicator_type, indicator)` |
| `gaps.json` | List of `{source, date, reason}`, one per day with no usable daily snapshot |
| `report.json` | `{until, counts, coverage}` |

**Gaps (FR-3).** A gap is a day between a source's first daily snapshot and `until` (default: the newest snapshot) with no readable daily file. `reason` is either:

- `missing: no snapshot saved`, when there is no file for that day
- `unreadable: <file>: <error>`, when the file exists but cannot be read or has no rows. Nothing from that file is used.

The ThreatFox full export is a one-off baseline. It is loaded but not counted for gaps.

**Report.** `counts` holds `files`, `files_unreadable`, `rows_read:<source>`, `rows_skipped:<source>`, `merged:<source>` and `evidence_records`. `coverage` gives, per source, `days_ok`, `days_gap` and `percent_ok` (NFR-6 target: 90%).

Build of 2026-11-16: 55 files, 572,865 evidence records, ThreatFox 26/27 days (96.3%, the gap is 2026-11-03), IPsum 27/27 days (100%).

## 3. Decision record

One per indicator per evaluation.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `decision_id` | string (UUID) | yes | Unique ID |
| `sequence` | integer | yes | Position in the log, starting at 1 |
| `indicator` | string | yes | The normalised indicator decided on |
| `indicator_type` | enum | yes | As in the evidence record |
| `action` | enum | yes | `ignore`, `monitor` or `block` |
| `score` | number 0-100 | yes | Final weighted score after staleness adjustments |
| `flags` | list of enum | yes | Any of `conflicting`, `stale`, `single_source`, `allowlisted`, `insufficient_evidence`; empty list if none |
| `explanation` | object | yes | See below |
| `evidence` | list | yes | One item per evidence record: `{evidence_id, source, verdict, confidence, observed_at, age_days, weight, contribution, raw_ref}`. Empty only when no source has reported the indicator. |
| `policy` | object | yes | `{id, version, sha256}` of the policy file used (`sha256` is of the file with LF line endings) |
| `decided_at` | datetime | yes | When the decision was made |
| `expires_at` | datetime | yes | After this time the decision must be re-evaluated (SR-4) |
| `engine_version` | string | yes | Git commit or package version of the engine |
| `prev_hash` | string (64 hex) | yes | `hash` of the previous decision; 64 zeros for the first |
| `hash` | string (64 hex) | yes | SHA-256 of this record (see section 5) |

### Explanation object

| Field | Type | Description |
| --- | --- | --- |
| `summary` | string | One or two plain-language sentences, e.g. "Monitor: reported by ThreatFox (confidence 100) but not seen on IPsum; single source." |
| `rules_applied` | list of string | Safety rule IDs that affected the outcome, e.g. `["SR-1", "SR-3"]` |
| `threshold` | object | `{monitor: n, block: n}` used for this decision |
| `newest_evidence_age_days` | number | Age of the newest evidence used (SR-9) |

## 4. Example

```json
{
  "decision_id": "5b0c8a2e-3f1d-4c9a-9a51-0c6f2d7e8b14",
  "sequence": 42,
  "indicator": "c2.example-bad.test",
  "indicator_type": "domain",
  "action": "monitor",
  "score": 72.0,
  "flags": ["single_source"],
  "explanation": {
    "summary": "Monitor: ThreatFox reports this domain as a Vidar botnet C2 (confidence 75). The score of 72 is above the block threshold, but there is only one source and its confidence is below 90, so SR-1 caps the action at monitor.",
    "rules_applied": ["SR-1"],
    "threshold": {"monitor": 40, "block": 70},
    "newest_evidence_age_days": 0.1
  },
  "evidence": [
    {
      "evidence_id": "threatfox:1234567",
      "source": "threatfox",
      "verdict": "malicious",
      "confidence": 75,
      "observed_at": "2026-10-21T09:40:48Z",
      "age_days": 0.1,
      "weight": 0.96,
      "contribution": 72.0,
      "raw_ref": {"file": "data/raw/threatfox/threatfox-daily-2026-10-21.json", "row": 118}
    }
  ],
  "policy": {"id": "default", "version": "0.1.0", "sha256": "<sha256 of policies/default.yaml>"},
  "decided_at": "2026-10-21T12:00:00Z",
  "expires_at": "2026-10-28T12:00:00Z",
  "engine_version": "<git commit>",
  "prev_hash": "<hash of decision 41>",
  "hash": "<sha256 of this record>"
}
```

The values above are illustrative. Weights and thresholds come from the policy file.

## 5. Hash chain

- `hash` = SHA-256 of the record serialised as canonical JSON (keys sorted, no extra whitespace, UTF-8) with the `hash` field removed.
- `prev_hash` of decision *n* equals `hash` of decision *n-1*. The first decision uses 64 zeros.
- `verify` recomputes every hash in order and fails at the first mismatch or missing `sequence` number (SR-7, NFR-3).
- Built in `src/blast_radius/audit.py`. Commands: `python -m blast_radius.audit list | show N | verify | head`.

What `verify` detects: an edited field in any decision; a removed, inserted or reordered decision; a broken line; an edit where the attacker also fixed that record's own hash (the next record's `prev_hash` no longer matches).

What it does not detect on its own, and how that is covered:

| Limit | Mitigation |
| --- | --- |
| Decisions removed from the end of the file leave a shorter chain that is still valid | Record the head hash (`audit head`) somewhere else, e.g. the worklog or a commit message, and run `verify --expect-head <hash>` |
| Someone who edits a decision and recomputes every later hash produces a valid new chain | Same: the new head will not match the recorded one. A keyed hash (HMAC) or anchoring the head in Git are options for semester 2 |

## 6. Validation rules

A decision is rejected (not saved) if any of these fail:

| Rule | Reason |
| --- | --- |
| All required fields present and of the right type | FR-15 |
| `evidence` has at least one item (unless ignore with `insufficient_evidence`), each item has a `raw_ref` with `file` and `row`, and each `evidence_id` exists in `evidence.jsonl` when that check is asked for | SR-10, NFR-1 |
| `monitor` or `block` has at least one evidence item with weight above 0 | SR-3, SR-10 |
| `action` is `block` only if SR-1 holds (two sources, or one with confidence of at least 90) and `allowlisted` is not in `flags` | SR-1, SR-2 |
| `action` is not `block` when `conflicting` is in `flags` | SR-5 |
| `expires_at` is later than `decided_at` | SR-4 |
| `policy` (`id`, `version`, `sha256`) matches the validated policy that is loaded | SR-6 |

These checks are in `src/blast_radius/checks.py`. The decide command runs them on every decision before printing or saving it.

## 7. Open questions

- Should the expiry depend on the action (for example 7 days for block, 30 for ignore)?
- Should one decision per indicator be stored for every run, or only when the action changes?
- ~~`raw_ref.row` 0-based for ThreatFox daily JSON~~ Resolved in v0.3: `row` is 1-based for every source (for daily JSON, item n of `data`).
- Should the engine join a `url` or `domain` to the IP or host it contains (e.g. a ThreatFox URL on an IP that IPsum also lists), or only match identical indicators?
- Antivirus can quarantine raw threat-intel files. Windows Defender removed `threatfox-daily-2026-11-03.json` because it contains Linux malware download URLs. That day is now recorded as a gap. Should raw files be stored compressed, or the `data/raw/` folder excluded from scanning?
