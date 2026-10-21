# Requirements (v0.1)

Status: draft for supervisor review, 21 Oct 2026.
Scope: Semester 1 (December) prototype. Semester-two items are listed at the end and are out of scope here.

Priority uses MoSCoW: **M** must, **S** should, **C** could.

## Functional requirements

### Data collection and ingestion

| ID | Requirement | Priority | Milestone |
| --- | --- | --- | --- |
| FR-1 | The system shall collect a dated raw snapshot from ThreatFox and IPsum once per day without manual action. | M | M2 |
| FR-2 | The system shall store every raw file unchanged, with the source and collection date in its path. | M | M2 |
| FR-3 | The system shall record each failed or empty collection as a gap rather than silently skipping it. | M | M3 |
| FR-4 | The system shall load ThreatFox records (full export and daily files) and IPsum records into a common normalised format: source, indicator, indicator type, verdict, confidence, observed time. | M | M3 |
| FR-5 | Each normalised record shall reference the raw file and row it came from. | M | M3 |
| FR-6 | The system shall merge repeated sightings of the same indicator from the same source into one record, keeping first and last seen times. | S | M3 |

### Decision engine

| ID | Requirement | Priority | Milestone |
| --- | --- | --- | --- |
| FR-7 | The system shall compute a score for an indicator from all its evidence using per-source weights. | M | M4 |
| FR-8 | The system shall map the score to an action (ignore, monitor or block) using configurable thresholds. | M | M4 |
| FR-9 | The system shall reduce the weight of evidence older than a configurable age (staleness). | M | M4 |
| FR-10 | The system shall detect and flag conflicting evidence between sources and shall not recommend block on conflicting evidence alone. | M | M4 |
| FR-11 | Every recommendation shall include a plain-language explanation listing the evidence, weights and rules used. | M | M4 |
| FR-12 | The system shall produce a decision for a single indicator from the command line. | M | M4 |

### Policy and audit trail

| ID | Requirement | Priority | Milestone |
| --- | --- | --- | --- |
| FR-13 | Weights, thresholds and staleness rules shall be defined in versioned YAML policy files, not in code. | M | M5 |
| FR-14 | The system shall reject a policy file with missing or invalid fields and report which field is wrong. | M | M5 |
| FR-15 | Each decision shall record the policy version, evidence references, decision time and expiry time. | M | M5 |
| FR-16 | Decisions shall be saved to persistent storage and listable after a restart. | M | M5 |
| FR-17 | Each saved decision shall include the hash of the previous decision, and a verify command shall detect any edited or removed decision. | S | M5 |

### Assurance

| ID | Requirement | Priority | Milestone |
| --- | --- | --- | --- |
| FR-18 | An automated test suite (L1) shall check behaviour for missing, stale and conflicting evidence against the safety rules in `hazards.md`. | M | M6 |
| FR-19 | The L1 checks shall run automatically on every push (CI). | M | M6 |
| FR-20 | The system shall replay one fixed dataset against two policies and report which decisions change (L2). | S | M6 |
| FR-21 | A dashboard view of decisions. A command-line demo is acceptable for December. | C | Semester 2 |

## Non-functional requirements

| ID | Requirement | Measure | Priority |
| --- | --- | --- | --- |
| NFR-1 | Traceability | Any decision can be traced to its raw data in one step through evidence references. | M |
| NFR-2 | Explainability | A reader with security knowledge but no knowledge of the code can understand why an action was chosen from the explanation alone. | M |
| NFR-3 | Tamper evidence | Editing or deleting any saved decision is detected by the verify command. | S |
| NFR-4 | Reproducibility | Running the same data and policy twice gives identical decisions. | M |
| NFR-5 | Configurability | Changing a weight or threshold needs a policy edit only, no code change. | M |
| NFR-6 | Reliability of collection | At least 90% of days between 21 Oct and 4 Dec have a successful snapshot from both sources. | S |
| NFR-7 | Performance | Scoring the full ThreatFox snapshot (about 117,000 IOCs) completes in under 5 minutes on a laptop. | S |
| NFR-8 | Security of secrets | API keys are never committed; they are read from `.env` locally and from GitHub secrets in CI. | M |
| NFR-9 | Data terms | Use of each dataset follows its terms (abuse.ch fair use; IPsum Unlicense) and is documented in `data/DATASETS.md`. | M |
| NFR-10 | Maintainability | Core modules have unit tests; tests pass in CI before merge to `main`. | S |

## Traceability to hazards

| Hazard (see `hazards.md`) | Covered by |
| --- | --- |
| H1 Blocking a legitimate indicator | FR-8, FR-10, FR-11, FR-18 |
| H2 Acting on stale evidence | FR-9, FR-15, FR-18 |
| H3 Ignoring conflicting sources | FR-10, FR-18 |
| H4 Missing or invalid policy | FR-13, FR-14 |
| H5 Undetected change to decision log | FR-17, NFR-3 |
| H6 Silent collection gaps | FR-3, NFR-6 |
| H7 Untraceable decisions | FR-5, FR-15, NFR-1 |
| H8 Leaked API key | NFR-8 |

## Out of scope for December (semester two)

- Four feeds instead of two.
- Formal verification of policies with Z3.
- Full runtime controls and Shuffle (SOAR) integration.
- Main evaluation, including 30-day comparisons and the practitioner study.
