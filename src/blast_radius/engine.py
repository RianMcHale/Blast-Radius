"""Scoring and explained decisions (M4: FR-7 to FR-11).

decide(indicator_type, indicator, evidence, at, policy) takes every evidence
record for one indicator (from any source) and returns a decision dict in the
shape of decision-schema.md section 3. The fields `sequence`, `prev_hash` and
`hash` are added by the decision log in M5.

How the score works
-------------------
1. Each evidence record gets a weight = source weight x freshness.
   Freshness is 1.0 up to the source's max age, then falls in a straight line
   to 0 at twice the max age, after which the evidence is ignored (SR-3).
2. Its contribution is weight x confidence (0-100).
3. Contributions are combined with a "noisy-OR":
       score = 100 x (1 - (1 - c1/100) x (1 - c2/100) x ...)
   One source on its own scores its contribution. A second source that agrees
   raises the score, but it can never pass 100. Adding evidence never lowers
   the score.
4. The score is mapped to an action with the thresholds (FR-8). Safety rules
   can then cap the action at monitor (SR-1, SR-2, SR-5).

Only evidence with the same indicator_type and indicator is combined (SR-12).
The same input, time and policy always give the same decision (NFR-4).
"""

from __future__ import annotations

import copy
import uuid
from datetime import datetime, timedelta, timezone

from . import __version__
from .policy import policy_sha256

ACTIONS = ("ignore", "monitor", "block")
SOURCE_NAMES = {"threatfox": "ThreatFox", "ipsum": "IPsum"}
TYPE_NAMES = {"ip": "IP", "domain": "domain", "url": "URL", "md5": "MD5 hash", "sha1": "SHA-1 hash",
              "sha256": "SHA-256 hash"}
THREAT_NAMES = {"botnet_cc": "botnet C2", "payload_delivery": "payload delivery site",
                "cc_skimming": "card-skimming site"}
# Fixed namespace so decision_id is the same for the same input (NFR-4).
DECISION_NAMESPACE = uuid.UUID("6f1c2a52-8d0e-4b7e-9d3c-5a1e0b9f4c21")


# --- time helpers -------------------------------------------------------------

def parse_time(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def age_days(observed_at: str, at: datetime) -> float:
    """Days between the evidence and the decision time. Evidence dated after the
    decision time (clock skew) counts as age 0."""
    return max(0.0, (at - parse_time(observed_at)).total_seconds() / 86400)


# --- scoring ------------------------------------------------------------------

def freshness(age: float, max_age: float) -> float:
    """SR-3: 1.0 up to max_age, straight line down to 0 at 2 x max_age."""
    if age <= max_age:
        return 1.0
    if age >= 2 * max_age:
        return 0.0
    return 1.0 - (age - max_age) / max_age


def _get(ev, name):
    return ev[name] if isinstance(ev, dict) else getattr(ev, name)


def _get_optional(ev, name):
    return ev.get(name) if isinstance(ev, dict) else getattr(ev, name, None)


def score_evidence(evidence: list, at: datetime, policy: dict) -> list[dict]:
    """One scored item per evidence record, in the decision's evidence format."""
    items = []
    for ev in evidence:
        source = _get(ev, "source")
        src = policy["sources"].get(source)
        if src is None:
            raise ValueError(f"policy has no settings for source '{source}'")
        age = age_days(_get(ev, "observed_at"), at)
        fresh = freshness(age, src["max_age_days"])
        weight = round(src["weight"] * fresh, 4)
        confidence = int(_get(ev, "confidence"))
        items.append({
            "evidence_id": _get(ev, "evidence_id"),
            "source": source,
            "verdict": _get(ev, "verdict"),
            "confidence": confidence,
            "observed_at": _get(ev, "observed_at"),
            "age_days": round(age, 1),
            "weight": weight,
            "contribution": round(weight * confidence, 1),
            # SR-10: the raw file and row this evidence came from.
            "raw_ref": copy.deepcopy(_get_optional(ev, "raw_ref")),
            # Used for the explanation only; dropped from the saved record.
            "_freshness": fresh,
            "_max_age": src["max_age_days"],
            "_threat_type": _get(ev, "threat_type"),
            "_malware": _get(ev, "malware"),
        })
    # Stable order: strongest first, then by ID (NFR-4).
    items.sort(key=lambda i: (-i["contribution"], i["evidence_id"]))
    return items


def combine(contributions: list[float]) -> float:
    """Noisy-OR of 0-100 contributions."""
    remaining = 1.0
    for c in contributions:
        remaining *= 1 - max(0.0, min(100.0, c)) / 100
    return round(100 * (1 - remaining), 1)


def action_for(score: float, thresholds: dict) -> str:
    if score >= thresholds["block"]:
        return "block"
    if score >= thresholds["monitor"]:
        return "monitor"
    return "ignore"


# --- decision -----------------------------------------------------------------

def decide(indicator_type: str, indicator: str, evidence: list, at: datetime | None = None,
           policy: dict | None = None) -> dict:
    """Return one decision record for one indicator.

    `evidence` is a list of Evidence objects or dicts (as in evidence.jsonl)
    for this exact indicator_type and indicator. It may be empty.
    """
    from .policy import load_policy

    policy = policy or load_policy()
    at = at or datetime.now(timezone.utc).replace(microsecond=0)
    thresholds = policy["thresholds"]

    for ev in evidence:  # SR-12: never mix types or indicators
        if _get(ev, "indicator_type") != indicator_type or _get(ev, "indicator") != indicator:
            raise ValueError(
                f"evidence {_get(ev, 'evidence_id')} is for {_get(ev, 'indicator_type')}:"
                f"{_get(ev, 'indicator')}, not {indicator_type}:{indicator}")

    items = score_evidence(evidence, at, policy)
    used = [i for i in items if i["weight"] > 0]
    flags: list[str] = []
    rules: list[str] = []
    notes: list[str] = []

    # SR-3: reduced or ignored because of age
    reduced = [i for i in items if 0 < i["_freshness"] < 1]
    dropped = [i for i in items if i["_freshness"] == 0]
    if reduced or dropped:
        flags.append("stale")
        rules.append("SR-3")
        for i in reduced:
            notes.append(f"{SOURCE_NAMES.get(i['source'], i['source'])} evidence is {i['age_days']:g} days old "
                         f"(over {i['_max_age']} days), so its weight is reduced to {i['weight']:g}.")
        for i in dropped:
            notes.append(f"{SOURCE_NAMES.get(i['source'], i['source'])} evidence is {i['age_days']:g} days old "
                         f"(over {2 * i['_max_age']} days), so it is ignored.")

    score = combine([i["contribution"] for i in used])
    action = action_for(score, thresholds)
    base_action = action

    if not used:
        flags.append("insufficient_evidence")
        action = "ignore"
        notes.insert(0, "No current evidence for this indicator." if items
                     else "Not found in any source.")

    # Best current confidence per source (0 if the source has only old evidence)
    per_source: dict[str, float] = {}
    for i in items:
        current = i["confidence"] * i["_freshness"]
        per_source[i["source"]] = max(per_source.get(i["source"], 0.0), current)
    sources_used = sorted({i["source"] for i in used})

    if len(sources_used) == 1:
        flags.append("single_source")

    # SR-5: sources disagree
    if len(per_source) >= 2:
        gap = max(per_source.values()) - min(per_source.values())
        if gap > policy["conflict_margin"]:
            flags.append("conflicting")
            high = max(per_source, key=per_source.get)
            low = min(per_source, key=per_source.get)
            notes.append(f"Sources disagree: {SOURCE_NAMES.get(high, high)} gives {per_source[high]:.0f} but "
                         f"{SOURCE_NAMES.get(low, low)} gives {per_source[low]:.0f} "
                         f"(more than the {policy['conflict_margin']}-point margin).")
            if action == "block":
                action = "monitor"
                rules.append("SR-5")
                notes.append("SR-5 caps conflicting evidence at monitor.")

    # SR-1: block needs two sources, or one very confident source
    if action == "block" and len(sources_used) < 2:
        best = max(i["confidence"] for i in used)
        if best < policy["single_source_block_confidence"]:
            action = "monitor"
            rules.append("SR-1")
            notes.append(f"There is only one source and its confidence ({best}) is below "
                         f"{policy['single_source_block_confidence']}, so SR-1 caps the action at monitor.")

    # SR-2: allowlist
    if f"{indicator_type}:{indicator}" in set(policy.get("allowlist", [])):
        flags.append("allowlisted")
        if action == "block":
            action = "monitor"
            rules.append("SR-2")
            notes.append("The indicator is on the allowlist, so SR-2 means it is never blocked.")

    rules.append("SR-4")  # every decision expires
    newest_age = min((i["age_days"] for i in items), default=None)

    summary = _summary(action, base_action, score, thresholds, indicator_type, used, notes)
    decided_at = format_time(at)
    sha = policy_sha256(policy)
    decision_id = str(uuid.uuid5(DECISION_NAMESPACE, f"{indicator_type}:{indicator}|{decided_at}|{sha}"))

    return {
        "decision_id": decision_id,
        "indicator": indicator,
        "indicator_type": indicator_type,
        "action": action,
        "score": score,
        "flags": sorted(set(flags)),
        "explanation": {
            "summary": summary,
            "rules_applied": sorted(set(rules), key=lambda r: int(r.split("-")[1])),
            "threshold": {"monitor": thresholds["monitor"], "block": thresholds["block"]},
            "newest_evidence_age_days": newest_age,
        },
        "evidence": [{k: v for k, v in i.items() if not k.startswith("_")} for i in items],
        "policy": {"id": policy["id"], "version": policy["version"], "sha256": sha},
        "decided_at": decided_at,
        "expires_at": format_time(at + timedelta(days=policy["expiry_days"])),
        "engine_version": __version__,
    }


def _describe(item: dict, indicator_type: str) -> str:
    name = SOURCE_NAMES.get(item["source"], item["source"])
    if item["source"] == "ipsum":
        return f"{name} lists this IP as suspicious (confidence {item['confidence']}, from the number of blocklists)"
    tt = item["_threat_type"]
    what = THREAT_NAMES.get(tt, tt.replace("_", " ")) if tt else "malicious"
    family = f" {item['_malware']}" if item["_malware"] else ""
    kind = TYPE_NAMES.get(indicator_type, indicator_type)
    return f"{name} reports this {kind} as{family} {what} (confidence {item['confidence']})"


def _summary(action, base_action, score, thresholds, indicator_type, used, notes) -> str:
    """Plain-language explanation (FR-11, NFR-2)."""
    head = action.capitalize() + ": "
    if not used:
        return head + " ".join(notes)
    parts = [_describe(i, indicator_type) for i in used]
    sentence = head + "; ".join(parts) + "."
    if base_action == "block":
        position = f"at or above the block threshold of {thresholds['block']}"
    elif base_action == "monitor":
        position = f"between the monitor ({thresholds['monitor']}) and block ({thresholds['block']}) thresholds"
    else:
        position = f"below the monitor threshold of {thresholds['monitor']}"
    sentence += f" Score {score:g}, {position}."
    if notes:
        sentence += " " + " ".join(notes)
    return sentence
