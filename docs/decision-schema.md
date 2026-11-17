# Decision schema (v0.2)
 
Status: v0.1 drafted for supervisor review on 21 Oct 2026. v0.2 (17 Nov 2026) adds the fields created when sightings are merged (M3).
 
This document defines the two record types the system produces:
 
1. an **evidence record**, which is one normalised observation from a source (output of ingestion, M3)
2. a **decision record**, which is one recommendation with its explanation and audit fields (output of the engine, M4-M5)
All times are UTC in ISO 8601 (`2026-10-21T09:40:48Z`). All records are JSON. Decisions are appended one per line to `decisions.jsonl` (or a SQLite table with the same fields).
 
## 1. Evidence record
 
Built by the normaliser from raw files. Repeated sightings of the same indicator from the same source are merged into one record (FR-6), so there is one record per indicator per source. Records are rebuilt from the raw files each time and never edited by hand.
 
| Field | Type | Required | Description | ThreatFox source | IPsum source |
| --- | --- | --- | --- | --- | --- |
| `evidence_id` | string | yes | Stable ID, taken from the first sighting | `threatfox:<ioc_id>` | `ipsum:<first date>:<ip>` |
| `source` | enum | yes | `threatfox` or `ipsum` | constant | constant |
| `indicator` | string | yes | Normalised value: lower-case domain/URL host, IP without port, hash in lower case | `ioc_value` (port split off) | IP column |
| `indicator_type` | enum | yes | `ip`, `domain`, `url`, `md5`, `sha1`, `sha256` | from `ioc_type` (`ip:port` becomes `ip`) | `ip` |
| `port` | integer | no | Port, when the source gives one | from `ioc_value` | none |
| `verdict` | enum | yes | `malicious` or `suspicious` | `malicious` | `suspicious` |
| `confidence` | integer 0-100 | yes | Source's confidence, mapped to 0-100 | `confidence_level` | mapped from list count (see below) |
| `threat_type` | string | no | Category, e.g. `botnet_cc`, `payload_delivery` | `threat_type` | none |
| `malware` | string | no | Malware family | `malware_printable` | none |
| `first_seen` | datetime | yes | When the source first reported it | `first_seen_utc` | snapshot date |
| `last_seen` | datetime | no | Last report, if known | `last_seen_utc` (often empty) | snapshot date |
| `observed_at` | datetime | yes | Time used for staleness: `last_seen` if present, else `first_seen` | derived | derived |
| `raw_ref` | object | yes | Where the latest sighting came from: `{"file": "...", "row": n}`, plus `"member"` for a file inside a zip | export or daily file + row | ipsum file + line |
| `collected_at` | datetime | yes | When our collector saved the newest raw file used (midnight UTC of the file's date; the full export uses its "Last updated" time) | collector | collector |
| `sightings` | integer | yes | How many raw rows were merged into this record | count | count of daily lists |
| `raw_refs` | list | yes | First and latest raw reference (both the same item if seen once) | from merge | from merge |
| `source_ids` | list of string | yes | Every ThreatFox IOC ID merged into this record | `threatfox:<ioc_id>` values | empty list |
| `ports` | list of integer | yes | Every port seen for an IP; empty list if none | from `ioc_value` | empty list |
 
**IPsum count to confidence (initial mapping, to be justified):** 1 list = 20, 2 = 40, 3 = 60, 4 = 75, 5 or more = 90.
 
**Merging rules (FR-6):**
 
- Records merge on (`source`, `indicator_type`, `indicator`). Evidence from different sources is never merged; combining sources is the engine's job (M4).
- `first_seen` is the earliest sighting and `last_seen` the latest; `observed_at` is `last_seen` when known, else `first_seen`.
- `confidence`, `threat_type`, `malware`, `port` and `raw_ref` come from the most recent sighting, because that is what the source says now.
- ThreatFox `ip:port` IOCs for the same IP become one `ip` record, with all ports in `ports`.
- IPsum gives no dates of its own, so each daily list counts as a sighting on that date. An IP that leaves the list stops getting newer sightings and becomes stale.
- Rows of an unsupported type (for example ThreatFox `sha3_384_hash`) are skipped and counted in `report.json`, never dropped silently.
**Collection gaps (FR-3):** a gap is a day, between a source's first daily snapshot and the newest snapshot, with no readable daily file. Missing files, failed fetches (`query_status` not `ok`) and empty or corrupt files are all gaps, and no rows from such files are used. Gaps are written to `data/processed/gaps.json` as `{source, date, reason}`, and the share of good days per source goes in `report.json` (NFR-6). The ThreatFox full export is a one-off baseline and is not counted for gaps.
 
## 2. Decision record
 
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
| `evidence` | list | yes | At least one item: `{evidence_id, source, verdict, confidence, observed_at, age_days, weight, contribution}` |
| `policy` | object | yes | `{id, version, sha256}` of the policy file used |
| `decided_at` | datetime | yes | When the decision was made |
| `expires_at` | datetime | yes | After this time the decision must be re-evaluated (SR-4) |
| `engine_version` | string | yes | Git commit or package version of the engine |
| `prev_hash` | string (64 hex) | yes | `hash` of the previous decision; 64 zeros for the first |
| `hash` | string (64 hex) | yes | SHA-256 of this record (see section 4) |
 
### Explanation object
 
| Field | Type | Description |
| --- | --- | --- |
| `summary` | string | One or two plain-language sentences, e.g. "Monitor: reported by ThreatFox (confidence 100) but not seen on IPsum; single source." |
| `rules_applied` | list of string | Safety rule IDs that affected the outcome, e.g. `["SR-1", "SR-3"]` |
| `threshold` | object | `{monitor: n, block: n}` used for this decision |
| `newest_evidence_age_days` | number | Age of the newest evidence used (SR-9) |
 
## 3. Example
 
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
      "contribution": 72.0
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
 
## 4. Hash chain
 
- `hash` = SHA-256 of the record serialised as canonical JSON (keys sorted, no extra whitespace, UTF-8) with the `hash` field removed.
- `prev_hash` of decision *n* equals `hash` of decision *n-1*. The first decision uses 64 zeros.
- `verify` recomputes every hash in order and fails at the first mismatch or missing `sequence` number (SR-7, NFR-3).
## 5. Validation rules
 
A decision is rejected (not saved) if any of these fail:
 
| Rule | Reason |
| --- | --- |
| All required fields present and of the right type | FR-15 |
| `evidence` has at least one item and each `evidence_id` exists | SR-10, NFR-1 |
| `action` is `block` only if SR-1 holds (two sources, or one with confidence of at least 90) and `allowlisted` is not in `flags` | SR-1, SR-2 |
| `action` is not `block` when `conflicting` is in `flags` | SR-5 |
| `expires_at` is later than `decided_at` | SR-4 |
| `policy.version` matches a policy that passed validation | SR-6 |
 
## Open questions
 
- Should the expiry depend on the action (for example 7 days for block, 30 for ignore)?
- Should one decision per indicator be stored for every run, or only when the action changes?
 