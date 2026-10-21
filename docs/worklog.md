# Work log

One entry per week: what was done, evidence, problems, and the next three tasks.

## Week 6 (19-25 Oct)

**Done:**
- Accounts created: GitHub, abuse.ch (Auth-Key), Zotero.
- Tools installed: Python 3.12, Git, GitHub CLI, VS Code. Virtual environment set up (`.venv`).
- Repository created with the agreed folder layout (`src/`, `tests/`, `data/`, `docs/`, `policies/`, `.github/workflows/`).
- Supervisor emailed about December scope, module deadlines and ethics (issue 1.1).
- Labels, milestones and issues created from the schedule; project board set up (issue 1.2).
- Chose existing datasets over building a custom one: ThreatFox (abuse.ch) and IPsum as the two sources, VirusTotal label-dynamics dataset for testing later.
- First snapshots saved and recorded in `data/DATASETS.md`: ThreatFox full export (116,677 IOCs, export timestamp 2026-10-21 09:41 UTC) and IPsum (120,591 IPs). Closes issue 1.3 and milestone M1.
- Daily collector written (`src/blast_radius/collect.py`) and run locally: 2,503 ThreatFox IOCs from the last day and 120,591 IPsum IPs.
- GitHub Actions workflow (`.github/workflows/collect.yml`) added and run manually; it committed a fresh ThreatFox snapshot to `main`. Scheduled daily at 06:00 UTC. Issue 2.1 closes after a second scheduled day.
- Requirements v0.1 drafted (`docs/requirements.md`, issue 2.3).

**Evidence:**
- Repo setup: commit 07d45e7
- First successful snapshot: commit 4c0da64
- Collector: commit bbfb77b
- Workflow run: commit a487a5f (bot commit from GitHub Actions)
- Requirements: commit

**Problems:**
- Late start due to pressure from other assignments, which put M1 behind schedule (due 18 Oct). Recovered: M1 completed 21 Oct, a day ahead of the catch-up date.
- Activating the virtual environment differs between PowerShell and Git Bash (`source .venv/Scripts/activate` in Git Bash).
- The project folder is inside OneDrive, which syncs `.venv`. Watch for file-lock errors.

**First successful snapshot:** 21 Oct 2026 (commit 4c0da64)

**Next 3 tasks:** 2.4 hazards and safety rules, 2.5 architecture and decision format, 2.2 literature summary. Then send the design pack (M2) on Mon 26 Oct.
