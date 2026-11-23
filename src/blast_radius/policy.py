"""Scoring policy: loaded from YAML and validated (M5: FR-13, FR-14, SR-6).

The weights, thresholds and staleness rules live in policies/*.yaml, not in
code (FR-13). load_policy() reads a file, checks every field and refuses to
return a policy with a missing, unknown or out-of-range field. The error names
each bad field (FR-14). There is no silent default: if the file is wrong, the
engine does not run (SR-6).

Check a policy file from the command line:
  python -m blast_radius.policy                       (policies/default.yaml)
  python -m blast_radius.policy policies/strict.yaml
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

from .normalise import normalise_domain, normalise_ip, normalise_url

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_PATH = REPO_ROOT / "policies" / "default.yaml"

INDICATOR_TYPES = ("ip", "domain", "url", "md5", "sha1", "sha256")
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
TOP_LEVEL = ("id", "version", "sources", "thresholds", "single_source_block_confidence",
             "conflict_margin", "expiry_days", "allowlist")
SOURCE_FIELDS = ("weight", "max_age_days")
THRESHOLD_FIELDS = ("monitor", "block")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


class PolicyError(ValueError):
    """A policy file that cannot be used. `errors` lists every problem found."""

    def __init__(self, where: str, errors: list[str]):
        self.where = where
        self.errors = errors
        super().__init__(f"invalid policy {where}:\n" + "\n".join(f"  - {e}" for e in errors))


# --- reading YAML -------------------------------------------------------------

class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects a key written twice in the same mapping.

    Plain PyYAML keeps the last value without a warning, so a pasted second
    `block:` line would silently change the threshold.
    """


def _construct_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key '{key}'", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def read_policy_file(path: Path) -> tuple[dict, bytes]:
    """Return (parsed content, raw bytes). Raises PolicyError if unreadable."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise PolicyError(str(path), [f"cannot read file: {exc.strerror or exc}"]) from None
    try:
        data = yaml.load(raw.decode("utf-8"), Loader=_StrictLoader)
    except UnicodeDecodeError:
        raise PolicyError(str(path), ["file is not UTF-8 text"]) from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f"line {mark.line + 1}, column {mark.column + 1}: " if mark else ""
        problem = getattr(exc, "problem", None) or str(exc)
        raise PolicyError(str(path), [f"not valid YAML: {where}{problem}"]) from None
    return data, raw


# --- validation ---------------------------------------------------------------

def _is_number(value) -> bool:
    # bool is a subclass of int in Python, but `weight: yes` is a mistake.
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _number(errors, field, value, low, high, low_inclusive=True, integer=False):
    if value is None:
        errors.append(f"{field}: missing")
        return
    if not _is_number(value) or (integer and not isinstance(value, int)):
        kind = "a whole number" if integer else "a number"
        errors.append(f"{field}: must be {kind} (got {value!r})")
        return
    above_low = value >= low if low_inclusive else value > low
    if not above_low or value > high:
        lo = f"{low} <=" if low_inclusive else f"{low} <"
        errors.append(f"{field}: must be {lo} value <= {high} (got {value})")


def _unknown(errors, prefix, mapping, allowed):
    for key in mapping:
        if key not in allowed:
            errors.append(f"{prefix}{key}: unknown field (allowed: {', '.join(allowed)})")


def _check_allowlist_entry(errors, field, entry):
    if not isinstance(entry, str) or ":" not in entry:
        errors.append(f"{field}: must be \"type:indicator\", e.g. \"ip:8.8.8.8\" (got {entry!r})")
        return
    itype, value = entry.split(":", 1)
    if itype not in INDICATOR_TYPES:
        errors.append(f"{field}: unknown indicator type '{itype}' (allowed: {', '.join(INDICATOR_TYPES)})")
        return
    try:
        if itype == "ip":
            expected = normalise_ip(value)
        elif itype == "domain":
            expected = normalise_domain(value)
        elif itype == "url":
            expected = normalise_url(value)
        else:
            if len(value) != HASH_LENGTHS[itype] or not re.fullmatch(r"[0-9a-fA-F]+", value):
                raise ValueError(f"not a {HASH_LENGTHS[itype]}-character hex string")
            expected = value.lower()
    except ValueError as exc:
        errors.append(f"{field}: '{value}' is not a valid {itype} ({exc})")
        return
    if expected != value:
        # SR-12: the engine matches normalised values, so this entry would never match.
        errors.append(f"{field}: '{value}' is not normalised, write it as \"{itype}:{expected}\"")


def validate_policy(data) -> list[str]:
    """Return a list of problems with a parsed policy. Empty list means valid."""
    if not isinstance(data, dict):
        return [f"(top level): must be a mapping of fields (got {type(data).__name__})"]
    errors: list[str] = []
    _unknown(errors, "", data, TOP_LEVEL)

    pid = data.get("id")
    if pid is None:
        errors.append("id: missing")
    elif not isinstance(pid, str) or not NAME_RE.match(pid):
        errors.append(f"id: must be lower-case letters, digits, '-' or '_' (got {pid!r})")

    version = data.get("version")
    if version is None:
        errors.append("version: missing")
    elif not isinstance(version, str) or not VERSION_RE.match(version):
        hint = " (put it in quotes)" if _is_number(version) else ""
        errors.append(f"version: must be a string like \"0.1.0\"{hint} (got {version!r})")

    sources = data.get("sources")
    if sources is None:
        errors.append("sources: missing")
    elif not isinstance(sources, dict) or not sources:
        errors.append("sources: must list at least one source")
    else:
        for name, settings in sources.items():
            prefix = f"sources.{name}"
            if not isinstance(name, str) or not NAME_RE.match(name):
                errors.append(f"{prefix}: source name must be lower case (got {name!r})")
            if not isinstance(settings, dict):
                errors.append(f"{prefix}: must have weight and max_age_days")
                continue
            _unknown(errors, prefix + ".", settings, SOURCE_FIELDS)
            _number(errors, f"{prefix}.weight", settings.get("weight"), 0, 1)
            _number(errors, f"{prefix}.max_age_days", settings.get("max_age_days"), 0, 3650,
                    low_inclusive=False)

    thresholds = data.get("thresholds")
    if thresholds is None:
        errors.append("thresholds: missing")
    elif not isinstance(thresholds, dict):
        errors.append("thresholds: must have monitor and block")
    else:
        _unknown(errors, "thresholds.", thresholds, THRESHOLD_FIELDS)
        before = len(errors)
        _number(errors, "thresholds.monitor", thresholds.get("monitor"), 0, 100, low_inclusive=False)
        _number(errors, "thresholds.block", thresholds.get("block"), 0, 100, low_inclusive=False)
        if len(errors) == before and thresholds["monitor"] >= thresholds["block"]:
            errors.append(f"thresholds.monitor: must be below thresholds.block "
                          f"(got monitor {thresholds['monitor']}, block {thresholds['block']})")

    _number(errors, "single_source_block_confidence", data.get("single_source_block_confidence"), 0, 100)
    _number(errors, "conflict_margin", data.get("conflict_margin"), 0, 100)
    _number(errors, "expiry_days", data.get("expiry_days"), 0, 365, low_inclusive=False)

    allowlist = data.get("allowlist")
    if allowlist is None:
        errors.append("allowlist: missing (write `allowlist: []` for none)")
    elif not isinstance(allowlist, list):
        errors.append(f"allowlist: must be a list (got {type(allowlist).__name__})")
    else:
        for n, entry in enumerate(allowlist, start=1):
            _check_allowlist_entry(errors, f"allowlist[{n}]", entry)
    return errors


# --- loading ------------------------------------------------------------------

def _canonical_sha256(content: dict) -> str:
    text = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def file_sha256(raw: bytes) -> str:
    """SHA-256 of the policy file with Windows line endings (CRLF) turned into LF.

    Git on Windows may check the file out with CRLF and GitHub Actions with LF.
    Without this the same policy would get two different hashes.
    """
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def load_policy(overrides: dict | None = None, path: Path | str | None = None) -> dict:
    """Read, validate and return a policy.

    The returned dict has the fields of the file plus `sha256`, the SHA-256 of
    the file (see file_sha256; on Git Bash `sha256sum policies/default.yaml`
    gives the same value when the file has LF line endings).

    `overrides` replaces top-level fields, for tests and what-if runs. The result
    is validated again, and `sha256` is then the hash of the changed content,
    so a decision made with overrides never claims to match the file.
    """
    path = Path(path) if path else DEFAULT_POLICY_PATH
    data, raw = read_policy_file(path)
    errors = validate_policy(data)
    if errors:
        raise PolicyError(str(path), errors)
    if not overrides:
        policy = copy.deepcopy(data)
        policy["sha256"] = file_sha256(raw)
        return policy
    policy = copy.deepcopy(data)
    policy.update(copy.deepcopy(overrides))
    errors = validate_policy(policy)
    if errors:
        raise PolicyError(f"{path} with overrides", errors)
    policy["sha256"] = _canonical_sha256(policy)
    return policy


def policy_sha256(policy: dict) -> str:
    """The policy's recorded hash (set by load_policy)."""
    if "sha256" in policy:
        return policy["sha256"]
    return _canonical_sha256(policy)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) > 1 or (args and args[0] in ("-h", "--help")):
        print("usage: python -m blast_radius.policy [policy.yaml]")
        return 0 if args and args[0] in ("-h", "--help") else 2
    path = Path(args[0]) if args else DEFAULT_POLICY_PATH
    try:
        policy = load_policy(path=path)
    except PolicyError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"OK: {path}")
    print(f"  id {policy['id']}, version {policy['version']}")
    print(f"  sha256 {policy['sha256']}")
    print(f"  sources {', '.join(sorted(policy['sources']))}; thresholds monitor "
          f"{policy['thresholds']['monitor']}, block {policy['thresholds']['block']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
