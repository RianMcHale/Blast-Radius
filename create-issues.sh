#!/usr/bin/env bash
# Creates labels, milestones and issues for Blast Radius.
# Run from inside your blast-radius folder in Git Bash, after 'gh auth login'.
set -e

gh label create 'setup' --color 1d76db --description 'Repo, tools and admin' --force
gh label create 'data' --color 0e8a16 --description 'Datasets, collector and ingestion' --force
gh label create 'research' --color 5319e7 --description 'Papers and notes' --force
gh label create 'design' --color fbca04 --description 'Requirements, hazards and architecture' --force
gh label create 'engine' --color d93f0b --description 'Scoring and decisions' --force
gh label create 'policy' --color c5def5 --description 'Policy files and audit trail' --force
gh label create 'assurance' --color b60205 --description 'Checks, CI and replay' --force
gh label create 'report' --color 0052cc --description 'Report, demo and submission' --force
gh label create 'ethics' --color e99695 --description 'Ethics approval' --force

gh api repos/{owner}/{repo}/milestones -f title='M1: Setup and first snapshot' -f due_on=2026-10-22T23:59:59Z -f description='Repo live, task board set up, first dated ThreatFox and IPsum snapshots saved.' > /dev/null
gh api repos/{owner}/{repo}/milestones -f title='M2: Design ready; collector running' -f due_on=2026-10-26T23:59:59Z -f description='Requirements, hazards, architecture and decision format sent to supervisor; daily collector running.' > /dev/null
gh api repos/{owner}/{repo}/milestones -f title='M3: Two-source dataset' -f due_on=2026-10-30T23:59:59Z -f description='ThreatFox and IPsum normalised into traceable records.' > /dev/null
gh api repos/{owner}/{repo}/milestones -f title='M4: First end-to-end decision' -f due_on=2026-11-06T23:59:59Z -f description='A recommendation with explanation produced from real data.' > /dev/null
gh api repos/{owner}/{repo}/milestones -f title='M5: Recorded decisions and policy' -f due_on=2026-11-13T23:59:59Z -f description='Policies in YAML; decisions saved with version, evidence, expiry and hash chain.' > /dev/null
gh api repos/{owner}/{repo}/milestones -f title='M6: L1 checks and L2 replay' -f due_on=2026-11-20T23:59:59Z -f description='Example checks run in CI; one dataset replayed against two policies.' > /dev/null
gh api repos/{owner}/{repo}/milestones -f title='M7: Stable demo and draft report' -f due_on=2026-11-27T23:59:59Z -f description='Demo rehearsed; report draft sent to supervisor.' > /dev/null
gh api repos/{owner}/{repo}/milestones -f title='M8: Semester package submitted' -f due_on=2026-12-04T23:59:59Z -f description='Final report, docs and presentation submitted.' > /dev/null

gh issue create --title '[1.1] Confirm December scope and deadlines with supervisor' --label 'setup' --milestone 'M1: Setup and first snapshot' --body 'Email the supervisor the December scope (two-source prototype, explainable decisions, saved decisions, basic policy checks, small replay demo) and ask for the official module deadlines.

Done when: Reply received; deadlines copied into docs/worklog.md.

Schedule task: 1.1'
gh issue create --title '[1.2] Set up repository, task board and work log' --label 'setup' --milestone 'M1: Setup and first snapshot' --body 'Create the private blast-radius repo with README, Python .gitignore, folder layout, requirements.txt and docs/worklog.md. Create the GitHub Project board and add every issue.

Done when: Repo pushed; board shows all issues; first work-log entry written.

Schedule task: 1.2'
gh issue create --title '[1.3] Download first ThreatFox and IPsum snapshots' --label 'data' --milestone 'M1: Setup and first snapshot' --body 'Download the full ThreatFox export and today'\''s ipsum.txt. Save them under data/raw/ with the date in the path. Record source URL, download date, terms and row count in data/DATASETS.md.

Done when: Both files saved; DATASETS.md has one row per file; date logged in the work log.

Schedule task: 1.3'
gh issue create --title '[2.1] Automate daily collection with GitHub Actions' --label 'data' --milestone 'M2: Design ready; collector running' --body 'Write src/blast_radius/collect.py to fetch the last day of ThreatFox IOCs (API get_iocs, days=1) and today'\''s ipsum.txt into dated files. Run it daily from .github/workflows/collect.yml using the THREATFOX_AUTH_KEY secret.

Done when: Workflow has run green on two separate days and committed both files each time.

Schedule task: 2.1'
gh issue create --title '[2.2] Summarise key papers' --label 'research' --milestone 'M2: Design ready; collector running' --body 'Summarise the key papers in docs/literature.md: TI feed quality (Reading the Tea Leaves; FeedMeter), safety engineering (STPA), policy-as-code, VirusTotal label dynamics. Store each in Zotero.

Done when: At least 6 papers summarised, each with a '\''how it affects Blast Radius'\'' line.

Schedule task: 2.2'
gh issue create --title '[2.3] Draft requirements v0.1' --label 'design' --milestone 'M2: Design ready; collector running' --body 'Write docs/requirements.md with numbered functional (FR-1...) and non-functional (NFR-1...) requirements for the December scope.

Done when: Every December-scope feature maps to at least one requirement.

Schedule task: 2.3'
gh issue create --title '[2.4] Draft hazards and safety rules v0.1' --label 'design' --milestone 'M2: Design ready; collector running' --body 'Write docs/hazards.md: an STPA-style list of hazards (e.g. blocking a legitimate IP, acting on stale evidence, ignoring conflicting sources) and a safety rule for each.

Done when: Each hazard has an ID, cause, consequence and at least one safety rule.

Schedule task: 2.4'
gh issue create --title '[2.5] Sketch architecture and decision format' --label 'design' --milestone 'M2: Design ready; collector running' --body 'Draw the components and data flow in docs/architecture.drawio (export a PNG). Write docs/decision-schema.md listing every field a decision record holds.

Done when: Diagram and schema committed and linked from the README.

Schedule task: 2.5'
gh issue create --title '[2.6] Check ethics requirements for practitioner study' --label 'ethics' --milestone 'M2: Design ready; collector running' --body 'Find the university ethics form, who approves it and the lead time. Decide with the supervisor whether the study stays in scope.

Done when: Process, deadline and decision recorded in the work log.

Schedule task: 2.6'
gh issue create --title '[3.1] Load ThreatFox and IPsum as the two sources' --label 'data' --milestone 'M3: Two-source dataset' --body 'Write a loader for each source that reads the raw files in data/raw/ (full export plus daily files) into Python records.

Done when: Both loaders have tests and read every saved file without errors.

Schedule task: 3.1'
gh issue create --title '[3.2] Preserve raw data alongside parsed records' --label 'data' --milestone 'M3: Two-source dataset' --body 'Never edit raw files. Each parsed record keeps a pointer to its raw file and line or ID.

Done when: Any record can be traced back to its raw file in one step.

Schedule task: 3.2'
gh issue create --title '[3.3] Normalise source, indicator, verdict and observation time' --label 'data' --milestone 'M3: Two-source dataset' --body 'Map both sources to one schema: source, indicator, indicator type, verdict, confidence, observed_at. Map IPsum'\''s blocklist count to a confidence value and document the mapping.

Done when: Normalised schema documented; tests cover both sources.

Schedule task: 3.3'
gh issue create --title '[3.4] Handle duplicates and fetch failures' --label 'data' --milestone 'M3: Two-source dataset' --body 'Merge repeated sightings of the same indicator from the same source. Log failed or empty fetches as collection gaps.

Done when: Tests for duplicates and a failed fetch pass.

Schedule task: 3.4'
gh issue create --title '[4.1] Implement weighted scoring' --label 'engine' --milestone 'M4: First end-to-end decision' --body 'Score each indicator from its evidence using simple per-source weights from a config file.

Done when: Unit tests pass; weights are not hard-coded.

Schedule task: 4.1'
gh issue create --title '[4.2] Add action thresholds' --label 'engine' --milestone 'M4: First end-to-end decision' --body 'Map scores to actions (e.g. ignore, monitor, block) using thresholds from config.

Done when: Tests cover each threshold boundary.

Schedule task: 4.2'
gh issue create --title '[4.3] Handle stale or conflicting evidence' --label 'engine' --milestone 'M4: First end-to-end decision' --body 'Lower the weight of old evidence and flag indicators where sources disagree. Use the VirusTotal label-dynamics data to build test cases.

Done when: Tests cover stale, conflicting and agreeing evidence.

Schedule task: 4.3'
gh issue create --title '[4.4] Return recommendation with explanation' --label 'engine' --milestone 'M4: First end-to-end decision' --body 'Output the action plus the evidence, weights and rules that produced it, in plain language.

Done when: One command produces an explained decision from real data.

Schedule task: 4.4'
gh issue create --title '[5.1] Store policies in YAML with validation' --label 'policy' --milestone 'M5: Recorded decisions and policy' --body 'Move weights, thresholds and staleness rules into policies/*.yaml. Reject a file with missing or invalid fields.

Done when: Two example policies load; a broken one is rejected with a clear error.

Schedule task: 5.1'
gh issue create --title '[5.2] Add policy version, evidence references and expiry to decisions' --label 'policy' --milestone 'M5: Recorded decisions and policy' --body 'Each decision records the policy version used, the evidence IDs and an expiry time.

Done when: Decision schema updated and tested.

Schedule task: 5.2'
gh issue create --title '[5.3] Save decisions to persistent storage' --label 'policy' --milestone 'M5: Recorded decisions and policy' --body 'Save decisions to SQLite or JSON Lines.

Done when: Decisions survive a restart and can be listed.

Schedule task: 5.3'
gh issue create --title '[5.4] Add hash chain to the decision log' --label 'policy' --milestone 'M5: Recorded decisions and policy' --body 'Each saved decision stores the hash of the previous one. Add a verify command.

Done when: Verification passes, and fails when a saved decision is edited.

Schedule task: 5.4'
gh issue create --title '[6.1] Write L1 checks for missing, stale and conflicting evidence' --label 'assurance' --milestone 'M6: L1 checks and L2 replay' --body 'Write example checks (pytest) that run the engine on known inputs and assert the safety rules from docs/hazards.md hold.

Done when: At least one check per hazard type.

Schedule task: 6.1'
gh issue create --title '[6.2] Run checks in CI' --label 'assurance' --milestone 'M6: L1 checks and L2 replay' --body 'Add .github/workflows/ci.yml running pytest on every push.

Done when: CI badge in README is green.

Schedule task: 6.2'
gh issue create --title '[6.3] Replay one dataset against two policies (L2)' --label 'assurance' --milestone 'M6: L1 checks and L2 replay' --body 'Replay a fixed copy of the saved data against two policies and report which decisions change.

Done when: Replay report committed to docs/.

Schedule task: 6.3'
gh issue create --title '[CP1] Scope checkpoint: descope replay if behind' --label 'report' --milestone 'M6: L1 checks and L2 replay' --body 'On Sun 22 Nov decide whether to cut replay to one dataset and two policies.

Done when: Decision recorded in the work log.

Schedule task: CP1'
gh issue create --title '[7.1] Feature freeze' --label 'report' --milestone 'M7: Stable demo and draft report' --body 'No new features from Mon 23 Nov. Move unfinished work to a semester-two label.

Done when: All open feature issues relabelled.

Schedule task: 7.1'
gh issue create --title '[7.2] Join components and fix issues' --label 'report' --milestone 'M7: Stable demo and draft report' --body 'Run the full flow from raw data to saved decision and fix what breaks. A command-line demo is fine.

Done when: Full flow runs from a clean clone using the README.

Schedule task: 7.2'
gh issue create --title '[7.3] Rehearse the demo' --label 'report' --milestone 'M7: Stable demo and draft report' --body 'Write a demo script and do a timed dry run.

Done when: Demo script committed; dry run under the time limit.

Schedule task: 7.3'
gh issue create --title '[7.4] Write report draft' --label 'report' --milestone 'M7: Stable demo and draft report' --body 'Architecture, datasets, results so far, limitations and semester-two tasks.

Done when: Complete draft sent to supervisor.

Schedule task: 7.4'
gh issue create --title '[8.1] Apply supervisor feedback' --label 'report' --milestone 'M8: Semester package submitted' --body 'Work through every feedback point.

Done when: Each point marked done or answered.

Schedule task: 8.1'
gh issue create --title '[8.2] Finalise documentation and setup instructions' --label 'report' --milestone 'M8: Semester package submitted' --body 'README, setup steps and DATASETS.md are complete.

Done when: Someone else can run the demo from the README.

Schedule task: 8.2'
gh issue create --title '[8.3] Prepare presentation' --label 'report' --milestone 'M8: Semester package submitted' --body 'Slides and demo.

Done when: Slides finished and rehearsed.

Schedule task: 8.3'
gh issue create --title '[8.4] Agree semester-two backlog with supervisor' --label 'report' --milestone 'M8: Semester package submitted' --body 'Four feeds, Z3 verification, runtime controls, Shuffle integration, main evaluation.

Done when: Backlog agreed and written down.

Schedule task: 8.4'
gh issue create --title '[8.5] Back up and submit' --label 'report' --milestone 'M8: Semester package submitted' --body 'Back up the repo and data; submit to the confirmed deadlines.

Done when: Submission confirmation saved.

Schedule task: 8.5'
echo "Done: labels, milestones and issues created."
