"""Checks a decision must pass before it is shown or saved (M5: FR-15, SR-10).

These are the rules in decision-schema.md section 6. A decision that fails any
of them is rejected, never saved. They repeat some of the engine's own safety
rules on purpose: if a later change to the engine breaks SR-1, SR-2 or SR-5,
this second check still stops the decision.
"""

from __future__ import annotations

from .engine import ACTIONS, parse_time

FLAGS = {"conflicting", "stale", "single_source", "allowlisted", "insufficient_evidence"}
INDICATOR_TYPES = {"ip", "domain", "url", "md5", "sha1", "sha256"}
EVIDENCE_FIELDS = {"evidence_id": str, "source": str, "verdict": str, "confidence": int,
                   "observed_at": str, "age_days": (int, float), "weight": (int, float),
                   "contribution": (int, float), "raw_ref": dict}
FIELDS = {"decision_id": str, "indicator": str, "indicator_type": str, "action": str,
          "score": (int, float), "flags": list, "explanation": dict, "evidence": list,
          "policy": dict, "decided_at": str, "expires_at": str, "engine_version": str}


class DecisionError(ValueError):
    """A decision that broke one of the rules. `errors` lists every problem."""

    def __init__(self, decision: dict, errors: list[str]):
        self.errors = errors
        what = f"{decision.get('indicator_type')}:{decision.get('indicator')}" if isinstance(decision, dict) else "?"
        super().__init__(f"decision for {what} rejected:\n" + "\n".join(f"  - {e}" for e in errors))


def _type_ok(value, kind) -> bool:
    return isinstance(value, kind) and not isinstance(value, bool)


def check_decision(decision: dict, policy: dict, evidence_ids: set[str] | None = None) -> list[str]:
    """Return every rule the decision breaks. Empty list means it may be saved.

    policy: the validated policy the decision was made with (from load_policy).
    evidence_ids: if given, every evidence_id in the decision must be in it
    (normally the IDs in evidence.jsonl).
    """
    if not isinstance(decision, dict):
        return ["decision must be a JSON object"]
    errors: list[str] = []

    # FR-15: required fields of the right type
    for name, kind in FIELDS.items():
        if name not in decision:
            errors.append(f"{name}: missing")
        elif not _type_ok(decision[name], kind):
            errors.append(f"{name}: wrong type ({type(decision[name]).__name__})")
    if errors:
        return errors

    if decision["action"] not in ACTIONS:
        errors.append(f"action: must be one of {', '.join(ACTIONS)} (got {decision['action']!r})")
    if decision["indicator_type"] not in INDICATOR_TYPES:
        errors.append(f"indicator_type: unknown ({decision['indicator_type']!r})")
    if not 0 <= decision["score"] <= 100:
        errors.append(f"score: must be 0-100 (got {decision['score']})")
    flags = set(decision["flags"])
    if flags - FLAGS:
        errors.append(f"flags: unknown {sorted(flags - FLAGS)}")

    # SR-10: evidence references
    evidence = decision["evidence"]
    if not evidence:
        # The one case with no evidence: an indicator no source has reported.
        if not (decision["action"] == "ignore" and "insufficient_evidence" in flags):
            errors.append("evidence: empty, but the action is not ignore with insufficient_evidence")
    for n, item in enumerate(evidence, start=1):
        if not isinstance(item, dict):
            errors.append(f"evidence[{n}]: must be an object")
            continue
        for name, kind in EVIDENCE_FIELDS.items():
            if name not in item or item[name] is None:
                errors.append(f"evidence[{n}].{name}: missing")
            elif not _type_ok(item[name], kind):
                errors.append(f"evidence[{n}].{name}: wrong type ({type(item[name]).__name__})")
        ref = item.get("raw_ref")
        if isinstance(ref, dict) and not (isinstance(ref.get("file"), str) and isinstance(ref.get("row"), int)):
            errors.append(f"evidence[{n}].raw_ref: must have file and row")
        if evidence_ids is not None and item.get("evidence_id") not in evidence_ids:
            errors.append(f"evidence[{n}].evidence_id: {item.get('evidence_id')!r} is not in the evidence dataset")

    used = [i for i in evidence if isinstance(i, dict) and _type_ok(i.get("weight"), (int, float)) and i["weight"] > 0]
    if decision["action"] != "ignore" and not used:
        errors.append(f"action: {decision['action']} with no current evidence")

    # SR-1, SR-2, SR-5: second check on block
    if decision["action"] == "block":
        sources = {i.get("source") for i in used}
        best = max((i.get("confidence", 0) for i in used), default=0)
        if len(sources) < 2 and best < policy["single_source_block_confidence"]:
            errors.append(f"action: block with one source of confidence {best} breaks SR-1 "
                          f"(needs two sources or confidence {policy['single_source_block_confidence']})")
        if "allowlisted" in flags:
            errors.append("action: block on an allowlisted indicator breaks SR-2")
        if "conflicting" in flags:
            errors.append("action: block with conflicting evidence breaks SR-5")

    # SR-4: expiry after decision time
    try:
        if parse_time(decision["expires_at"]) <= parse_time(decision["decided_at"]):
            errors.append("expires_at: must be later than decided_at (SR-4)")
    except ValueError:
        errors.append("decided_at / expires_at: must be times like 2026-11-23T00:00:00Z")

    # SR-6: made with the validated policy that is in use
    expected = {"id": policy["id"], "version": policy["version"], "sha256": policy["sha256"]}
    if decision["policy"] != expected:
        errors.append(f"policy: {decision['policy']} does not match the loaded policy {expected}")

    expl = decision["explanation"]
    for name in ("summary", "rules_applied", "threshold"):
        if name not in expl:
            errors.append(f"explanation.{name}: missing")
    return errors


def require_valid(decision: dict, policy: dict, evidence_ids: set[str] | None = None) -> dict:
    """Return the decision unchanged, or raise DecisionError."""
    errors = check_decision(decision, policy, evidence_ids)
    if errors:
        raise DecisionError(decision, errors)
    return decision
