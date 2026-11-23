# Blast Radius

Blast Radius is my final year project at South East Technological University (SETU). It recommends what to do about a threat indicator (an IP, domain, URL or file hash): **ignore**, **monitor** or **block**. Every recommendation comes with an explanation of the evidence behind it, the policy that produced it, and an expiry time. Policies are plain YAML files, decisions are saved in a tamper-evident log, and automated checks test the engine against a set of safety rules, so a bad recommendation is caught before it causes harm.

## December 2026 scope (Semester 1)

- Two-source prototype using real threat-intelligence data (ThreatFox and IPsum)
- Explainable recommendations (scoring, thresholds, stale and conflicting evidence)
- Saved decisions with policy version, evidence references, expiry and a hash chain
- Basic policy checks (L1) running in CI
- A rule-engine baseline (run time and decision counts) for the semester 2 comparison
- A short research note on where an AI model could fit

Planned for semester two: the L2 replay demo (one dataset replayed against two policies, moved from semester 1 in the 17 Nov re-plan), more feeds and indicator types, an AI-based model, formal policy verification with Z3, runtime controls, Shuffle (SOAR) integration and the main evaluation.

## Architecture Diagram

![Blast Radius Architecture Diagram](docs/architecture-diagram.png)

## Gantt Chart - 23rd November

![Blast Radius Gantt Chart](docs/blast-radius-gantt.png)

## Status

Dates follow the re-plan of 17 Nov 2026. Last updated 23 Nov 2026.

| Milestone | Due | Status |
| --- | --- | --- |
| M1: Setup and first snapshot | 22 Oct | Done (21 Oct) |
| M2: Design ready; collector running | 26 Oct | Done: design pack sent to supervisor; daily collector running |
| M3: Two-source dataset | Thu 19 Nov | Done (17 Nov, PR #35): 572,865 evidence records |
| M4: First end-to-end decision | Mon 23 Nov | Done early (19 Nov, PR #36): scoring, safety-rule caps, explanations |
| M5: Recorded decisions and YAML policy | Thu 26 Nov | Next (starts Tue 24 Nov) |
| M6: L1 checks in CI | Sat 28 Nov | Not started |
| Feature freeze and rule-engine baseline | Sun 29 Nov | Not started |
| M7: Report draft and demo to supervisor | Tue 1 Dec | Not started |
| M8: Semester package submitted | Fri 4 Dec | Not started |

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
.github/workflows/   collect.yml (daily collector); ci.yml (tests and L1 checks, M6)
data/                DATASETS.md, raw/ snapshots, processed/ (built locally, not committed),
                     archive/ (large files, not committed)
docs/                worklog, requirements, hazards, architecture, decision schema, literature
policies/            YAML policies (M5)
src/blast_radius/    collect.py        daily collector (ThreatFox, IPsum)
                     loaders.py        read raw ThreatFox and IPsum files
                     normalise.py      turn raw rows into evidence records
                     dataset.py        build data/processed/ (merge sightings, gap log)
                     policy.py         weights, thresholds, safety rules (YAML from M5)
                     engine.py         scoring, safety-rule caps, explanation
                     decide.py         command-line tool: decide one indicator or all
tests/               pytest tests (62 so far)
pytest.ini           lets pytest find src/
```

## Documents

- [Requirements](docs/requirements.md)
- [Hazards and safety rules](docs/hazards.md)
- [Work log](docs/worklog.md)
- [Decision schema](docs/decision-schema.md)
- Architecture: `docs/architecture.drawio` (diagram above)
- Ethics check: done
- Literature summary: in progress (`docs/literature.md`)

## Data terms and acknowledgements

- ThreatFox data is provided by abuse.ch under its [terms of use](https://threatfox.abuse.ch/faq/#tos) (fair use, non-commercial).
- IPsum by Miroslav Stampar is released under the Unlicense.
- Parts of this project were developed with help from an AI assistant (Claude). This is declared in line with SETU guidance.

## Author

Rian McHale, Applied Computing - Foreniscs & Security, Year 4, South East Technological University (Waterford Campus). Supervisor: Kurt Pumares.
