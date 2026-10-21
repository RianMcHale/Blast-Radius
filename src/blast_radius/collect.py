"""Daily collector

Saves one dated raw snapshot per source:
  data/raw/threatfox/threatfox-daily-YYYY-MM-DD.json  (IOCs from the last day)
  data/raw/ipsum/ipsum-YYYY-MM-DD.txt                 (today's IPsum list)

Run from the repo root:  python src/blast_radius/collect.py
Needs THREATFOX_AUTH_KEY in the environment or in .env.
Exits with an error if any source fails, so a gap shows as a failed run.
"""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = REPO_ROOT / "data" / "raw"

THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
IPSUM_URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
TIMEOUT = 60  # seconds


def collect_threatfox(auth_key: str, date: str) -> Path:
    response = requests.post(
        THREATFOX_API,
        headers={"Auth-Key": auth_key},
        json={"query": "get_iocs", "days": 1},
        timeout=TIMEOUT,
    )
    response.raise_for_status()
    payload = response.json()

    if payload.get("query_status") != "ok" or not payload.get("data"):
        raise RuntimeError(f"ThreatFox returned no data: {payload.get('query_status')}")

    out = RAW_DIR / "threatfox" / f"threatfox-daily-{date}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"ThreatFox: {len(payload['data'])} IOCs -> {out.relative_to(REPO_ROOT)}")
    return out


def collect_ipsum(date: str) -> Path:
    response = requests.get(IPSUM_URL, timeout=TIMEOUT)
    response.raise_for_status()
    text = response.text

    ips = [line for line in text.splitlines() if line and not line.startswith("#")]
    if not ips:
        raise RuntimeError("IPsum file contained no IPs")

    out = RAW_DIR / "ipsum" / f"ipsum-{date}.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"IPsum: {len(ips)} IPs -> {out.relative_to(REPO_ROOT)}")
    return out


def main() -> int:
    load_dotenv(REPO_ROOT / ".env")
    auth_key = os.environ.get("THREATFOX_AUTH_KEY")
    if not auth_key:
        print("THREATFOX_AUTH_KEY is not set", file=sys.stderr)
        return 1

    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    failures = 0

    for name, job in (
        ("ThreatFox", lambda: collect_threatfox(auth_key, date)),
        ("IPsum", lambda: collect_ipsum(date)),
    ):
        try:
            job()
        except Exception as exc:  # report and carry on with the other source
            print(f"{name} failed: {exc}", file=sys.stderr)
            failures += 1

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
