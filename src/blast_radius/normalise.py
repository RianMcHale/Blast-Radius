"""Map raw rows to the evidence record in decision-schema.md (issue 3.3).

normalise(row) returns an Evidence record, or None if the row has a type the
system does not handle (counted and reported, never silently dropped).
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

from .loaders import RawRow

# IPsum: how many blocklists list the IP -> confidence (0-100).
# Starting values from decision-schema.md; justify these in the report.
IPSUM_CONFIDENCE = {1: 20, 2: 40, 3: 60, 4: 75}
IPSUM_CONFIDENCE_MAX = 90  # 5 or more lists

THREATFOX_TYPES = {
    "ip:port": "ip",
    "domain": "domain",
    "url": "url",
    "md5_hash": "md5",
    "sha1_hash": "sha1",
    "sha256_hash": "sha256",
}


@dataclass
class Evidence:
    evidence_id: str
    source: str
    indicator: str
    indicator_type: str
    verdict: str
    confidence: int
    first_seen: str
    observed_at: str
    collected_at: str
    raw_ref: dict
    last_seen: str | None = None
    port: int | None = None
    threat_type: str | None = None
    malware: str | None = None
    # Filled in by dataset.merge() when repeated sightings are combined (FR-6).
    sightings: int = 1
    raw_refs: list = field(default_factory=list)
    source_ids: list = field(default_factory=list)
    ports: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def to_iso(value: str | None) -> str | None:
    """'2026-10-21 09:40:48' or '2026-10-21 09:40:48 UTC' -> '2026-10-21T09:40:48Z'."""
    if value is None:
        return None
    value = str(value).strip().removesuffix("UTC").strip()
    if not value or value.lower() in {"null", "none", "n/a"}:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    return None


def normalise_ip(value: str) -> str:
    return str(ipaddress.ip_address(value.strip().strip("[]")))


def normalise_domain(value: str) -> str:
    return value.strip().rstrip(".").lower()


def normalise_url(value: str) -> str:
    parts = urlsplit(value.strip())
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, ""))


def split_ip_port(value: str) -> tuple[str, int | None]:
    value = value.strip()
    if value.startswith("["):  # [IPv6]:port
        host, _, port = value[1:].partition("]:")
        return host, int(port) if port.isdigit() else None
    if value.count(":") == 1:  # IPv4:port
        host, port = value.split(":")
        return host, int(port) if port.isdigit() else None
    return value, None


def ipsum_confidence(count: int) -> int:
    return IPSUM_CONFIDENCE.get(count, IPSUM_CONFIDENCE_MAX if count >= 5 else 0)


def _clean(value) -> str | None:
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def normalise_threatfox(row: RawRow) -> Evidence | None:
    f = row.fields
    # The API uses id/ioc/first_seen; the CSV export uses ioc_id/ioc_value/first_seen_utc.
    ioc_id = _clean(f.get("id") or f.get("ioc_id"))
    raw_value = _clean(f.get("ioc") or f.get("ioc_value"))
    raw_type = (_clean(f.get("ioc_type")) or "").lower()
    indicator_type = THREATFOX_TYPES.get(raw_type)
    if not ioc_id or not raw_value or indicator_type is None:
        return None

    port = None
    try:
        if indicator_type == "ip":
            host, port = split_ip_port(raw_value)
            indicator = normalise_ip(host)
        elif indicator_type == "domain":
            indicator = normalise_domain(raw_value)
        elif indicator_type == "url":
            indicator = normalise_url(raw_value)
        else:
            indicator = raw_value.lower()
    except ValueError:
        return None

    first_seen = to_iso(f.get("first_seen") or f.get("first_seen_utc"))
    if first_seen is None:
        return None
    last_seen = to_iso(f.get("last_seen") or f.get("last_seen_utc"))

    try:
        confidence = max(0, min(100, int(f.get("confidence_level"))))
    except (TypeError, ValueError):
        confidence = 0

    return Evidence(
        evidence_id=f"threatfox:{ioc_id}",
        source="threatfox",
        indicator=indicator,
        indicator_type=indicator_type,
        verdict="malicious",
        confidence=confidence,
        first_seen=first_seen,
        last_seen=last_seen,
        observed_at=last_seen or first_seen,
        collected_at=row.collected_at,
        raw_ref=row.raw_ref,
        port=port,
        threat_type=_clean(f.get("threat_type")),
        malware=_clean(f.get("malware_printable")),
    )


def normalise_ipsum(row: RawRow) -> Evidence | None:
    try:
        indicator = normalise_ip(row.fields["ip"])
    except (KeyError, ValueError):
        return None
    seen = f"{row.snapshot_date}T00:00:00Z"
    return Evidence(
        evidence_id=f"ipsum:{row.snapshot_date}:{indicator}",
        source="ipsum",
        indicator=indicator,
        indicator_type="ip",
        verdict="suspicious",
        confidence=ipsum_confidence(row.fields["count"]),
        first_seen=seen,
        last_seen=seen,
        observed_at=seen,
        collected_at=row.collected_at,
        raw_ref=row.raw_ref,
    )


def normalise(row: RawRow) -> Evidence | None:
    if row.source == "threatfox":
        return normalise_threatfox(row)
    if row.source == "ipsum":
        return normalise_ipsum(row)
    return None
