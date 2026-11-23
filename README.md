# Blast Radius

Blast Radius is my final year project at South East Technological University (SETU). It recommends what to do about a threat indicator (an IP, domain, URL or file hash): **ignore**, **monitor** or **block**. Every recommendation comes with an explanation of the evidence behind it, the policy that produced it, and an expiry time. Policies are plain YAML files, decisions are saved in a tamper-evident log, and automated checks test the engine against a set of safety rules, so a bad recommendation is caught before it causes harm.

## December 2026 scope (Semester 1)

- Two-source prototype using real threat-intelligence data (ThreatFox and IPsum)
- Explainable recommendations (scoring, thresholds, stale and conflicting evidence)
- Saved decisions with policy version, evidence references, expiry and a hash chain
- Basic policy checks (L1) running in CI
- A small replay demo (L2): one dataset replayed against two policies

Planned for semester two: four feeds, formal policy verification with Z3, runtime controls, Shuffle (SOAR) integration and the main evaluation.

## Architecture Diagram

![Blast Radius Architecture Diagram](docs/architecture-diagram.png)

## Gantt Chart - 23rd November

![Blast Radius Gantt Chart](docs/blast-radius-gantt.png)

## Status

| Milestone | Due | Status |
| --- | --- | --- |
| M1: Setup and first snapshot | 22 Oct | Done (21 Oct) |
| M2: Design ready; collector running | 26 Oct | In progress: collector running, requirements and hazards drafted |
| M3: Two-source dataset | 30 Oct | Not started |
| M4: First end-to-end decision | 6 Nov | Not started |
| M5: Recorded decisions and policy | 13 Nov | Not started |
| M6: L1 checks and L2 replay | 20 Nov | Not started |
| M7: Stable demo and draft report | 27 Nov | Not started |
| M8: Semester package submitted | 4 Dec | Not started |

Progress is tracked in the [issues](../../issues), on the project board and in [docs/worklog.md](docs/worklog.md).

## Data

| Source | What it gives | Collected |
| --- | --- | --- |
| [ThreatFox](https://threatfox.abuse.ch/) (abuse.ch) | Malware IOCs with type, malware family, confidence (0-100), first and last seen | Full export once (21 Oct 2026), then the last day's IOCs daily |
| [IPsum](https://github.com/stamparm/ipsum) | Suspicious IPs, each with the number of public blocklists (out of 30+) that list it | Daily |

Raw files are stored unchanged in `data/raw/<source>/` with the date in the file name. Every downloaded file is recorded in [data/DATASETS.md](data/DATASETS.md) with its source, download time, size, record count and terms of use.

A GitHub Actions workflow runs the collector every day at 06:00 UTC and commits the new snapshots.

## Repository layout

```
.github/workflows/   collect.yml (daily collector); ci.yml (tests, from week 10)
data/                DATASETS.md, raw/ snapshots, archive/ (large files, not committed)
docs/                worklog, requirements, hazards, architecture, decision schema, literature
policies/            YAML policies (from week 9)
src/blast_radius/    Python package (collect.py so far)
tests/               pytest tests
```

## Documents

- [Requirements](docs/requirements.md)
- [Hazards and safety rules](docs/hazards.md)
- [Work log](docs/worklog.md)
- Architecture and decision schema: in progress (`docs/architecture.drawio`, `docs/decision-schema.md`)
- Literature summary: in progress (`docs/literature.md`)

## Data terms and acknowledgements

- ThreatFox data is provided by abuse.ch under its [terms of use](https://threatfox.abuse.ch/faq/#tos) (fair use, non-commercial).
- IPsum by Miroslav Stampar is released under the Unlicense.
- Parts of this project were developed with help from an AI assistant (Claude). This is declared in line with SETU guidance.

## Author

Rian McHale, Applied Computing - Foreniscs & Security, Year 4, South East Technological University (Waterford Campus). Supervisor: Kurt Pumares.
