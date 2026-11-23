# Work log
 
One entry per week: what was done, evidence, problems, and the next three tasks.
 
## Week 10 (16-22 Nov)
 
**Done:**
- Re-planned the rest of semester 1 on 17 Nov (see Next tasks). L2 replay (issue #24) moved to semester 2.
- M3 normalised dataset: loaders for ThreatFox daily JSON, the ThreatFox full export and IPsum; normaliser to the evidence record; merging of repeat sightings (FR-6); gap log (FR-3). 25 pytest tests pass. PR #35 merged 17 Nov, closing issues #10-#13 (3.1-3.4). Milestone M3 done.
- First real build: 572,865 evidence records in about 120 s, with the ThreatFox full export parsed. Outputs in `data/processed/` (rebuilt from `data/raw/`, not committed).
- `.gitignore` fixed so `data/processed/` and `.vscode/` are really ignored.
- `decision-schema.md` updated to v0.2 (adds `sightings`, `raw_refs`, `source_ids`, `ports`, merge and gap rules).
- M4 scoring and explained decisions, finished ahead of its 20-23 Nov slot: `policy.py`, `engine.py`, `decide.py` CLI. Weighted score (source weight x freshness x confidence, noisy-OR), thresholds (monitor 40, block 70), safety-rule caps SR-1, SR-2, SR-4, SR-5, and a plain-language explanation. 62 tests pass (25 M3, 36 engine, 1 raw_ref). PR #36 merged 19 Nov, closing issues #14-#17 (4.1-4.4). Milestone M4 done.
- Architecture, M3 and M4 walked through with supervisor on Thu 19 Nov. [Feedback: tbd]
**Evidence:**
- M3: commit 838747e, PR #35 (merge commit 700b9ba, 17 Nov)
- .gitignore fix: commit 66cadcc
- decision-schema v0.2: commits 97fca68 and 9bb4a0e
- M4: commit b75a263, PR #36 (merge commit 3a4cd13, 19 Nov)
- `decide --all` counts on real data:
  block: 48235
  monitor: 44722
  ignore: 481030
  flag conflicting: 217
  flag insufficient_evidence: 196408
  flag single_source: 377367
  flag stale: 304742
**Problems:**
- M3 started late (17 Nov instead of 27 Oct), so the remaining milestones were compressed into 2-3 days each.
- `raw_ref.row` was 0-based for ThreatFox daily JSON and 1-based elsewhere. Fixed in M4; dataset must be rebuilt. `decision-schema.md` v0.3 records this but is not committed yet.
- The committed `.gitignore` had UTF-16 characters, so `data/processed/` was not ignored. Fixed in 66cadcc.
- Known M4 gaps: weights and thresholds are a Python dict in `policy.py` until M5 moves them to YAML; stale/conflict tests (4.3) use synthetic cases, not the VirusTotal label-dynamics data; all numbers are starting values still to be justified (FeedMeter, IPsum list count).
- AI assistance: M3 and M4 code and tests were drafted with Claude, then reviewed, run on real data and adapted by me.
**Next 3 tasks:** M5 YAML policies + validation + hash-chained log and `verify` (issues #18-#21, Tue 24-Thu 26 Nov); M6 L1 safety checks in CI (#22, #23, Fri 27-Sat 28 Nov); feature freeze (#26) Sun 29 Nov. Then report draft + demo to supervisor Tue 1 Dec (#28, #29), feedback/docs/slides Wed 2-Thu 3 Dec (#30-#32), submit Fri 4 Dec (#34).
 
## Week 9 (9-15 Nov)
 
**Done:**
- Daily collection ran every day (bot commits 927b82f on 9 Nov to 369eea9 on 15 Nov).
**Problems:**
- Fell behind: M3 (due Fri 30 Oct) had not been started. Re-planned on 17 Nov.
**Next 3 tasks:** 3.1-3.4 M3 normalised dataset, then re-plan.
 
## Week 8 (2-8 Nov)
 
**Done:**
- Architecture diagram drawn as a static diagram (grouped boxes, icons, numbered arrows 1-12, semester 2 items dashed): `docs/architecture-diagram.png` and `.svg`, and an architecture section added to the README. An earlier interactive version was dropped as harder to read. Closes issue #8 (2.5) on 3 Nov.
- Daily collection ran every day (bot commits c611287 on 2 Nov to aa1d5d9 on 8 Nov).
**Evidence:**
- Diagram: commit f2e9a9a (3 Nov)
- README architecture section: commit fc5646c (3 Nov)
**Problems:**
- Windows Defender on my PC quarantined `data/raw/threatfox/threatfox-daily-2026-11-03.json` (TrojanDownloader:Linux/Dwnlodr.YAB!MTB). An ML false positive on Linux malware download URLs inside the IOC JSON; the file was never executed. The collector did save it (bot commit be9b855), but it is missing from my local copy, so a local build shows 3 Nov as a gap. Other ThreatFox files could be flagged too. Options: a Defender exclusion for `data/raw/`, or store raw feeds gzipped. A real example of hazard H6 for the report.
**Next 3 tasks:** 3.1-3.2 loaders, 3.3 normalise, 3.4 dedup and gaps (M3).
 
## Week 7 (26 Oct-1 Nov)
 
**Done:**
- Daily collection ran every day (bot commits 33330f7 on 26 Oct to f5fa754 on 1 Nov).
- Design pack (M2) drafts, committed 21 Oct, sent to supervisor.
**Problems:**
- M3 (due Fri 30 Oct) not started; other assignments took priority.
- Literature summary (issue #5, 2.2) still open; `docs/literature.md` exists from 21 Oct. [Status: In progress of being written up]
**Next 3 tasks:** 3.1-3.2 loaders, 3.3 normalise, 3.4 dedup and gaps (M3).
 
## Week 6 (19-25 Oct)
 
**Done:**
- Accounts created: GitHub, abuse.ch (Auth-Key), Zotero.
- Tools installed: Python 3.12, Git, GitHub CLI, VS Code. Virtual environment set up (`.venv`).
- Repository created with the agreed folder layout (`src/`, `tests/`, `data/`, `docs/`, `policies/`, `.github/workflows/`).
- Supervisor emailed about December scope, module deadlines and ethics (issue #1, 1.1, still open).
- Labels, milestones and issues created from the schedule; project board set up (issue #2, 1.2, closed 21 Oct).
- Chose existing datasets over building a custom one: ThreatFox (abuse.ch) and IPsum as the two sources, VirusTotal label-dynamics dataset for testing later.
- First snapshots saved and recorded in `data/DATASETS.md`: ThreatFox full export (116,677 IOCs, export timestamp 2026-10-21 09:41 UTC) and IPsum (120,591 IPs). Closes issue #3 (1.3) and milestone M1.
- Daily collector written (`src/blast_radius/collect.py`) and run locally: 2,503 ThreatFox IOCs from the last day and 120,591 IPsum IPs.
- GitHub Actions workflow (`.github/workflows/collect.yml`) added and run manually; it committed a fresh ThreatFox snapshot to `main`. Scheduled daily at 06:00 UTC. Closes issue #4 (2.1); daily bot snapshots every day since 22 Oct.
- Requirements v0.1 drafted (`docs/requirements.md`, issue #6, 2.3).
- Hazards and safety rules v0.1 drafted (`docs/hazards.md`, issue #7, 2.4).
- Decision schema v0.1 drafted (`docs/decision-schema.md`) and `docs/literature.md` started.
**Evidence:**
- Repo setup: commit 07d45e7
- First successful snapshot: commit 4c0da64
- Collector: commit 7d5b00d (PR #4 branch), workflow file bbfb77b
- Workflow run: commit a487a5f (bot commit from GitHub Actions)
- Requirements: commit dfcde35
- Hazards: commit f6091e4
- Decision schema + literature: commit aab4dd1
- README and worklog: commits 2fc3063, b2e9b0b
**Problems:**
- Late start due to pressure from other assignments, which put M1 behind schedule (due 18 Oct). Recovered: M1 completed 21 Oct, a day ahead of the catch-up date.
- Activating the virtual environment differs between PowerShell and Git Bash (`source .venv/Scripts/activate` in Git Bash).
- The project folder is inside OneDrive, which syncs `.venv`. Watch for file-lock errors.
**First successful snapshot:** 21 Oct 2026 (commit 4c0da64)
 
**Next 3 tasks:** 2.5 architecture and decision format, 2.2 literature summary, 2.6 ethics check. Then send the design pack (M2) on Mon 26 Oct.
 
**Supervisor meeting:** Fri 23 Oct (scope, deadlines, ethics, AI declaration).
 - research ai model integration
 - start off with the data set
    - expand the data sets (other types)
    - works with analyst cli -> explore ai based moddel + shuffle
- comparison of the performance of each of them 