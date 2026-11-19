"""Scoring policy: source weights, staleness, thresholds and caps (M4).

These are STARTING VALUES. Each one must be justified in the report (see the
`why` notes) and is tuned with the replay later. In M5 this dict moves into
policies/default.yaml and is validated on load (FR-13, FR-14, SR-6); the engine
only reads the keys below, so nothing else needs to change then.
"""

from __future__ import annotations

import copy
import hashlib
import json

DEFAULT_POLICY: dict = {
    "id": "default",
    "version": "0.1.0",
    "sources": {
        # weight: how much we trust the source overall (0-1).
        # max_age_days: evidence older than this loses weight; older than
        # twice this is ignored (SR-3).
        # why: ThreatFox entries are analyst-submitted with a confidence, so
        # full weight. IPsum is an aggregate of other blocklists with no
        # per-entry confidence, so slightly less. IPsum is republished daily,
        # so an IP that has dropped off for a week is likely no longer listed;
        # ThreatFox rarely updates last_seen, so its first_seen is given longer.
        "threatfox": {"weight": 1.0, "max_age_days": 30},
        "ipsum": {"weight": 0.8, "max_age_days": 7},
    },
    "thresholds": {"monitor": 40, "block": 70},  # FR-8
    # SR-1: block needs 2+ sources, or one source with at least this confidence.
    "single_source_block_confidence": 90,
    # SR-5: two sources whose current confidences differ by more than this
    # are treated as conflicting and capped at monitor.
    "conflict_margin": 50,
    # SR-4: every decision must be re-evaluated after this many days.
    "expiry_days": 7,
    # SR-2: indicators that are never blocked, as "type:indicator".
    "allowlist": [],
}


def load_policy(overrides: dict | None = None) -> dict:
    """Return a copy of the default policy with any top-level keys replaced."""
    policy = copy.deepcopy(DEFAULT_POLICY)
    if overrides:
        policy.update(copy.deepcopy(overrides))
    return policy


def policy_sha256(policy: dict) -> str:
    """Hash of the policy as canonical JSON. In M5 this becomes the hash of the
    YAML file itself."""
    text = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
