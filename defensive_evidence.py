"""Validate offline defensive-control records; never infer security impact."""
from __future__ import annotations

from dataclasses import dataclass
import re

CATEGORIES = ("disclosure", "alteration", "disruption", "destruction")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class ControlRecord:
    category: str
    observation: str
    positive_control: bool | None
    negative_control: bool | None
    evidence_sha256: str
    elapsed_s: float


def review(record: ControlRecord) -> dict:
    import math
    if record.category not in CATEGORIES:
        raise ValueError("Unknown security property")
    if record.observation not in ("pass", "fail", "not_tested"):
        raise ValueError("Invalid observation")
    for control in (record.positive_control, record.negative_control):
        if control is not None and type(control) is not bool:
            raise ValueError("Controls must be boolean or None")
    if not isinstance(record.evidence_sha256, str) or not _DIGEST.fullmatch(record.evidence_sha256):
        raise ValueError("Invalid SHA-256 digest")
    if (type(record.elapsed_s) not in (int, float)
            or not math.isfinite(record.elapsed_s) or record.elapsed_s < 0):
        raise ValueError("Invalid elapsed time")
    controls_passed = record.positive_control is True and record.negative_control is True
    status = record.observation if controls_passed and record.observation != "not_tested" else "inconclusive"
    return {"schema_version": 1, "category": record.category, "status": status,
            "evidence_sha256": record.evidence_sha256, "elapsed_s": record.elapsed_s,
            "controls_passed": controls_passed,
            "limitation": "Supplied evidence metadata is not independent verification or proof of impact."}


def summarize(records: list[ControlRecord]) -> dict:
    if len(records) > len(CATEGORIES):
        raise ValueError("At most one record per security property")
    outcomes = dict.fromkeys(CATEGORIES, "not_tested")
    seen_categories = set()
    seen_digests = set()
    for record in records:
        result = review(record)
        if record.category in seen_categories or record.evidence_sha256 in seen_digests:
            raise ValueError("Duplicate category or evidence digest")
        seen_categories.add(record.category)
        seen_digests.add(record.evidence_sha256)
        outcomes[record.category] = result["status"]
    return {"schema_version": 1, "outcomes": outcomes, "universal_immunity": "not_established",
            "limitation": "Distinct hashes do not establish independent sources or authenticity."}


def review_artifact(record: ControlRecord, artifact: bytes) -> dict:
    """Check actual supplied bytes as well as metadata; do not assert provenance."""
    import hashlib
    import hmac

    result = review(record)
    if not isinstance(artifact, bytes):
        raise TypeError("Artifact must be bytes")
    if len(artifact) > 8 * 1024 * 1024:
        raise ValueError("Artifact exceeds 8 MiB local review limit")
    matches = hmac.compare_digest(hashlib.sha256(artifact).hexdigest(),
                                  record.evidence_sha256)
    result["digest_matches"] = matches
    if not matches:
        result["status"] = "inconclusive"
    result["limitation"] = ("Digest matching checks byte consistency only; "
                            "it does not establish authenticity, independence or security impact.")
    return result
