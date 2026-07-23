"""Core screening logic: detect, classify, redact, audit.

Detection is deliberately regex-based and dependency-free so the reference
implementation is easy to read and easy to evaluate. The evaluation harness
in eval/ measures exactly how far these heuristics go and where they fail.
Production deployments should swap in a stronger detector behind the same
interface (see README, Design notes).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Finding:
    """One detected entity: its type, character span, and severity."""
    type: str
    start: int
    end: int
    severity: str  # HIGH | MEDIUM | LOW


# Entity definitions: (type, severity, compiled pattern)
# Severity model:
#   HIGH   - direct identifiers with regulatory weight (SSN, MRN)
#   MEDIUM - identifying personal facts (name, DOB, street address)
#   LOW    - contact details (email, phone)
_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("SSN", "HIGH", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("MRN", "HIGH", re.compile(r"\b(?:MRN|Medical\s+Record\s+Number)\s*[:#]?\s*\d{6,10}\b", re.I)),
    ("DOB", "MEDIUM", re.compile(r"\b(?:DOB|date\s+of\s+birth)\s*[:\-]?\s*\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}\b", re.I)),
    ("NAME", "MEDIUM", re.compile(
        r"\b(?:Mr\.|Mrs\.|Ms\.|Dr\.)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?"
        r"|\b[Pp]atient\s+(?:named\s+)?[A-Z][a-z]+\s+[A-Z][a-z]+")),
    ("ADDRESS", "MEDIUM", re.compile(
        r"\b\d{1,5}\s+[A-Z][a-zA-Z]+\s+(?:Street|St|Avenue|Ave|Road|Rd|Drive|Dr|Lane|Ln|Boulevard|Blvd|Way|Court|Ct)\b\.?")),
    ("EMAIL", "LOW", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    ("PHONE", "LOW", re.compile(r"(?:\(\d{3}\)\s?|\b\d{3}[-.\s])\d{3}[-.\s]\d{4}\b")),
]

_SEVERITY_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


def screen(text: str) -> list[Finding]:
    """Return all findings in the text, sorted by position.

    Overlapping matches are kept only once, preferring the higher-severity
    (then earlier) finding, so an MRN number is not double-counted as a
    generic numeric pattern.
    """
    raw: list[Finding] = []
    for etype, severity, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            raw.append(Finding(etype, m.start(), m.end(), severity))

    raw.sort(key=lambda f: (-_SEVERITY_RANK[f.severity], f.start, -(f.end - f.start)))
    kept: list[Finding] = []
    for f in raw:
        if not any(f.start < k.end and k.start < f.end for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda f: f.start)


def classify(findings: list[Finding]) -> str:
    """Collapse findings to a document classification.

    restricted : any HIGH finding
    sensitive  : any MEDIUM or LOW finding
    clean      : no findings
    """
    if any(f.severity == "HIGH" for f in findings):
        return "restricted"
    if findings:
        return "sensitive"
    return "clean"


def redact(text: str, findings: list[Finding]) -> str:
    """Replace each finding span with a [TYPE] placeholder."""
    out = text
    for f in sorted(findings, key=lambda f: f.start, reverse=True):
        out = out[: f.start] + f"[{f.type}]" + out[f.end :]
    return out


# --------------------------------------------------------------------------
# Audit
# --------------------------------------------------------------------------

@dataclass
class AuditRecord:
    """Containment-friendly audit record.

    Stores a hash of the original text, never the text itself, plus the
    entity types found (not their values). Safe to ship to a log platform.
    """
    request_id: int
    timestamp: str
    classification: str
    entity_types: list[str]
    tier: str
    action: str
    text_sha256: str


class AuditLog:
    """In-memory audit log for the reference implementation."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    def record(self, text: str, classification: str, findings: list[Finding],
               tier: str, action: str) -> AuditRecord:
        rec = AuditRecord(
            request_id=len(self._records) + 1,
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            classification=classification,
            entity_types=sorted({f.type for f in findings}),
            tier=tier,
            action=action,
            text_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        )
        self._records.append(rec)
        return rec

    def entries(self) -> list[dict]:
        return [asdict(r) for r in self._records]
