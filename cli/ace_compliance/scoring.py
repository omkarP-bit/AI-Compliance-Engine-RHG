"""Risk scoring with diminishing returns per rule.

The server's ``risk_score`` is an average severity weight, so 80 copies of one
rule look exactly as bad as 80 distinct problems (and adding low findings can
even *lower* the score). The CLI keeps that value verbatim for compatibility
and adds this per-rule weighted index alongside it.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Any

from ace_compliance.models import Finding, Severity

WEIGHTS: dict[Severity, float] = {
    Severity.INFO: 0.1,
    Severity.LOW: 0.5,
    Severity.MEDIUM: 1.5,
    Severity.HIGH: 3.0,
    Severity.CRITICAL: 6.0,
}

#: Used when an older scanner response has no ``confidence`` field.
#: TODO: remove once every scanner emits a per-rule confidence.
DEFAULT_CONFIDENCE = 0.9

LOW_CONFIDENCE_THRESHOLD = 0.5


def resolve_confidence(data: dict[str, Any]) -> float:
    """Return a finding confidence in ``[0, 1]``.

    Accepts the numeric field the scanner now emits, tolerates a numeric
    string, and otherwise uses ``DEFAULT_CONFIDENCE``.
    """
    raw = data.get("confidence")
    if raw is None:
        return DEFAULT_CONFIDENCE
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_CONFIDENCE
    return max(0.0, min(1.0, value))


def weighted_total(findings: Iterable[Finding]) -> float:
    """Sum ``weight × (1 + log2(count))`` per rule.

    Diminishing returns mean 80 hits of one rule do not equal 80 distinct
    problems, while still counting repetition as somewhat worse.
    """
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.rule_id, []).append(finding)

    total = 0.0
    for items in grouped.values():
        weight = WEIGHTS[max(f.severity for f in items)]
        total += weight * (1 + math.log2(len(items)))
    return total


def risk_index(findings: Iterable[Finding]) -> float:
    """Map the weighted total onto a 0-10 risk index."""
    total = weighted_total(findings)
    return round(10 * (1 - math.exp(-total / 12)), 2)


def grade_for(score: float) -> str:
    """Letter grade for a 0-10 risk score (higher score is worse)."""
    if score < 2:
        return "A"
    if score < 4:
        return "B"
    if score < 6:
        return "C"
    if score < 8:
        return "D"
    return "F"


def noise_pct(findings: Iterable[Finding]) -> int:
    """Percentage of findings below the low-confidence threshold."""
    items = list(findings)
    if not items:
        return 0
    low = sum(1 for f in items if f.confidence < LOW_CONFIDENCE_THRESHOLD)
    return int(round(100 * low / len(items)))


def low_confidence_count(findings: Iterable[Finding]) -> int:
    return sum(1 for f in findings if f.confidence < LOW_CONFIDENCE_THRESHOLD)


def average_confidence(findings: Iterable[Finding]) -> float:
    items = list(findings)
    if not items:
        return 0.0
    return sum(f.confidence for f in items) / len(items)
